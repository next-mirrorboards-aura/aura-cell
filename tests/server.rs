//! Komórka przez prawdziwy TLS, z klientem jak weryfikator dzwoniącego: przypina klucz serwera
//! (SPKI z uzgodnienia TLS, którego podpis sprawdza), a ważności, wystawcy i nazwy certyfikatu nie
//! sprawdza; zaufanie niesie raport, który wiąże ten klucz z nonce.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aura_cell::binding::{Binding, nonce_data, tls_data};
use aura_cell::report::{Configfs, Reporter, Tsm};
use aura_cell::server::{Cell, Limits, listen, serve};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

/// Klient bez sprawdzania certyfikatu: zapisuje SPKI serwera, a podpis uzgodnienia sprawdza, więc
/// serwer ma klucz prywatny do tego SPKI.
#[derive(Debug)]
struct Pin {
    seen: Mutex<Option<Vec<u8>>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        *self.seen.lock().unwrap() = Some(certificate.subject_public_key_info().as_ref().to_vec());

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

struct Running {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Running {
    async fn start(reporter: Reporter) -> Running {
        Running::start_with(reporter, Limits::CELL).await
    }

    async fn start_with(reporter: Reporter, limits: Limits) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cell = Arc::new(Cell {
            reporter,
            binding: Binding::generate().unwrap(),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            serve(listener, cell, limits, async move {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });

        Running {
            address,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn stop(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), self.task.take().unwrap())
            .await
            .expect("the server stops")
            .unwrap();
    }
}

struct Answer {
    status: u16,
    content_type: String,
    body: Vec<u8>,
    spki: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        assert_eq!(
            self.content_type,
            "application/json",
            "{}",
            String::from_utf8_lossy(&self.body)
        );
        serde_json::from_slice(&self.body).unwrap()
    }

    fn text(&self) -> String {
        assert_eq!(self.content_type, "text/plain; charset=utf-8");
        String::from_utf8(self.body.clone()).unwrap()
    }
}

/// Klient TLS z przypinaniem i protokołami ALPN `alpn`.
fn client(alpn: &[&[u8]]) -> (ClientConfig, Arc<Pin>) {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let pin = Arc::new(Pin {
        seen: Mutex::new(None),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&pin) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();

    (config, pin)
}

async fn call(address: SocketAddr, method: &str, path: &str, body: &[u8]) -> Answer {
    let (config, pin) = client(&[b"http/1.1"]);
    let stream = TcpStream::connect(address).await.unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);

    let request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, "aura-cell")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    let spki = pin
        .seen
        .lock()
        .unwrap()
        .clone()
        .expect("the client saw the certificate");

    Answer {
        status,
        content_type,
        body,
        spki,
    }
}

fn nonce() -> [u8; 64] {
    std::array::from_fn(|i| i as u8)
}

fn quote_body(bind_tls: Option<bool>) -> Vec<u8> {
    let mut body = json!({ "nonce": STANDARD.encode(nonce()) });
    if let Some(bind_tls) = bind_tls {
        body["bind_tls"] = json!(bind_tls);
    }

    serde_json::to_vec(&body).unwrap()
}

fn decode(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap()).unwrap()
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

#[tokio::test]
async fn the_report_binds_the_key_of_the_tls_session_to_the_nonce() {
    let cell = Running::start(Reporter::Dev).await;

    let info = call(cell.address, "GET", "/info", b"").await;
    assert_eq!(info.status, 200);
    let info_json = info.json();
    assert_eq!(
        keys(&info_json),
        ["protocol_version", "tee_platform", "tls_public_key"]
    );
    assert_eq!(info_json["tee_platform"], "dev");
    assert_eq!(info_json["protocol_version"], "5");
    assert_eq!(
        decode(&info_json["tls_public_key"]),
        info.spki,
        "/info gives the key of the TLS session"
    );

    let quote = call(cell.address, "POST", "/quote", &quote_body(Some(true))).await;
    assert_eq!(quote.status, 200);
    assert_eq!(quote.spki, info.spki, "one key for the life of the process");
    let quote_json = quote.json();
    assert_eq!(quote_json["tls_bound"], true);
    assert_eq!(
        decode(&quote_json["report"]),
        [b"DEV\0".as_slice(), &tls_data(&quote.spki, &nonce())].concat()
    );

    cell.stop().await;
}

#[tokio::test]
async fn a_report_without_binding_carries_the_tagged_nonce() {
    let cell = Running::start(Reporter::Dev).await;

    for body in [quote_body(None), quote_body(Some(false))] {
        let quote = call(cell.address, "POST", "/quote", &body).await.json();
        assert_eq!(
            keys(&quote),
            [
                "auxblob",
                "cert_chain",
                "report",
                "tee_platform",
                "tls_bound"
            ]
        );
        assert_eq!(quote["tls_bound"], false);
        assert_eq!(
            decode(&quote["report"]),
            [b"DEV\0".as_slice(), &nonce_data(&nonce())].concat()
        );
    }

    cell.stop().await;
}

/// H1 (AF-Q227, FW-279): dzwoniący, który zna nonce ofiary, podaje w trybie bez wiązania nonce
/// równy wiązaniu swojego klucza. Raport niesie go pod znacznikiem `nonce`, więc nie przechodzi
/// za wiązanie tego klucza z nonce ofiary.
#[tokio::test]
async fn a_report_without_binding_never_passes_for_a_binding() {
    let cell = Running::start(Reporter::Dev).await;

    let forged_key = Binding::generate().unwrap();
    let wanted = tls_data(forged_key.spki(), &nonce());
    let body = serde_json::to_vec(&json!({ "nonce": STANDARD.encode(wanted) })).unwrap();
    let quote = call(cell.address, "POST", "/quote", &body).await.json();
    let report = decode(&quote["report"]);
    assert_eq!(report[4..], nonce_data(&wanted));
    assert_ne!(
        report[4..],
        wanted,
        "the report binds a key the cell does not hold"
    );

    cell.stop().await;
}

#[tokio::test]
async fn what_is_not_a_quote_is_refused_with_a_short_text() {
    let cell = Running::start(Reporter::Dev).await;
    let n63 = STANDARD.encode([0u8; 63]);
    let n65 = STANDARD.encode([0u8; 65]);
    let good = STANDARD.encode(nonce());
    let large = vec![b' '; 4097];

    let cases: Vec<(&str, &str, Vec<u8>, u16, &str)> = vec![
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{good}","x":1}}"#).into_bytes(),
            400,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{good}","bind_tls":"yes"}}"#).into_bytes(),
            400,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"{".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"{}".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            br#"{"nonce":"***"}"#.to_vec(),
            400,
            "the nonce is not base64",
        ),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{n63}"}}"#).into_bytes(),
            400,
            "the nonce is not 64 bytes",
        ),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{n65}"}}"#).into_bytes(),
            400,
            "the nonce is not 64 bytes",
        ),
        (
            "POST",
            "/quote",
            large,
            413,
            "the request is larger than 4096 bytes",
        ),
        ("GET", "/quote", Vec::new(), 405, "method not allowed"),
        ("POST", "/info", Vec::new(), 405, "method not allowed"),
        ("DELETE", "/healthz", Vec::new(), 405, "method not allowed"),
        ("GET", "/", Vec::new(), 404, "not found"),
        ("GET", "/quote/", Vec::new(), 404, "not found"),
        ("GET", "/healthz", Vec::new(), 200, "ok"),
    ];

    for (method, path, body, status, text) in cases {
        let answer = call(cell.address, method, path, &body).await;
        assert_eq!(
            (answer.status, answer.text().as_str()),
            (status, text),
            "{method} {path} {}",
            String::from_utf8_lossy(&body)
        );
    }

    // Ciało o długości dokładnie granicy jeszcze przechodzi.
    let mut padded = quote_body(None);
    padded.resize(4096, b' ');
    assert_eq!(
        call(cell.address, "POST", "/quote", &padded).await.status,
        200
    );

    cell.stop().await;
}

/// configfs-tsm, które daje dostawcę, ale raportu nie: zapis `inblob` się nie udaje.
struct Broken;

impl Configfs for Broken {
    fn exists(&self, _: &Path) -> bool {
        true
    }

    fn mkdir(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn rmdir(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn read(&self, file: &Path) -> io::Result<Vec<u8>> {
        match file.file_name().unwrap().to_str().unwrap() {
            "provider" => Ok(b"sev_guest\n".to_vec()),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, _: &Path, _: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the detail of the guest"))
    }
}

#[tokio::test]
async fn a_missing_report_is_503_without_its_detail() {
    let tsm = Tsm::open(Box::new(Broken), Path::new("/tsm")).unwrap();
    let cell = Running::start(Reporter::Tsm(tsm)).await;

    let answer = call(cell.address, "POST", "/quote", &quote_body(None)).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (503, "no attestation report")
    );

    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(info["tee_platform"], "snp");

    cell.stop().await;
}

#[tokio::test]
async fn a_silent_connection_holds_no_one_else() {
    let cell = Running::start(Reporter::Dev).await;

    let _silent: Vec<TcpStream> = silent_connections(cell.address, 8).await;
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        call(cell.address, "GET", "/healthz", b""),
    )
    .await
    .expect("served past the silent connections");
    assert_eq!(answer.status, 200);

    cell.stop().await;
}

async fn silent_connections(address: SocketAddr, count: usize) -> Vec<TcpStream> {
    let mut streams = Vec::new();
    for _ in 0..count {
        streams.push(TcpStream::connect(address).await.unwrap());
    }

    streams
}

#[tokio::test]
async fn the_cell_speaks_only_http_1_1() {
    let cell = Running::start(Reporter::Dev).await;

    let (config, _) = client(&[b"h2"]);
    let stream = TcpStream::connect(cell.address).await.unwrap();
    let refused = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await;
    assert!(refused.is_err(), "a client of h2 alone got a session");

    // Bez ALPN klient dostaje zwykłe HTTP/1.1.
    let (config, _) = client(&[]);
    let stream = TcpStream::connect(cell.address).await.unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);

    let (config, _) = client(&[b"h2", b"http/1.1"]);
    let stream = TcpStream::connect(cell.address).await.unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    cell.stop().await;
}

/// Połączenie TLS z komórką bez HTTP: test sam pisze bajty żądania.
async fn raw(address: SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    let (config, _) = client(&[b"http/1.1"]);
    let stream = TcpStream::connect(address).await.unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await
        .unwrap()
}

#[tokio::test]
async fn reports_past_the_rate_are_429_and_the_rest_is_served() {
    let limits = Limits {
        reports_per_second: 1,
        report_burst: 2,
        ..Limits::CELL
    };
    let cell = Running::start_with(Reporter::Dev, limits).await;

    for n in 0..2 {
        let answer = call(cell.address, "POST", "/quote", &quote_body(None)).await;
        assert_eq!(answer.status, 200, "report {n} of the burst");
    }

    let answer = call(cell.address, "POST", "/quote", &quote_body(None)).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (429, "too many reports")
    );

    // Żądanie, które nie jest raportem, nie bierze żetonu, a inne ścieżki idą dalej.
    let answer = call(cell.address, "POST", "/quote", b"{}").await;
    assert_eq!(answer.status, 400);
    assert_eq!(call(cell.address, "GET", "/info", b"").await.status, 200);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let answer = call(cell.address, "POST", "/quote", &quote_body(None)).await;
    assert_eq!(answer.status, 200, "a report a second later");

    cell.stop().await;
}

#[tokio::test]
async fn a_connection_that_holds_back_its_body_is_cut_off() {
    let limits = Limits {
        connection: Duration::from_millis(500),
        ..Limits::CELL
    };
    let cell = Running::start_with(Reporter::Dev, limits).await;

    let mut tls = raw(cell.address).await;
    tls.write_all(
        b"POST /quote HTTP/1.1\r\nhost: aura-cell\r\ncontent-length: 100\r\n\r\n{\"nonce\"",
    )
    .await
    .unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut rest))
        .await
        .expect("the cell closes the connection");
    assert!(
        read.is_err() || rest.is_empty(),
        "an answer to half a body: {}",
        String::from_utf8_lossy(&rest)
    );

    cell.stop().await;
}

#[tokio::test]
async fn a_connection_carries_one_request() {
    let cell = Running::start(Reporter::Dev).await;

    let mut tls = raw(cell.address).await;
    tls.write_all(b"GET /healthz HTTP/1.1\r\nhost: aura-cell\r\n\r\nGET /healthz HTTP/1.1\r\nhost: aura-cell\r\n\r\n")
        .await
        .unwrap();
    let mut answers = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut answers))
        .await
        .expect("the cell closes the connection")
        .ok();
    let answers = String::from_utf8_lossy(&answers);
    assert_eq!(answers.matches("HTTP/1.1 200").count(), 1, "{answers}");
    assert!(answers.contains("connection: close"), "{answers}");

    cell.stop().await;
}

// A port another socket of the pod took first, in either family, is an error: the cell never
// listens in one family next to a tenant in the other.
#[tokio::test]
async fn the_cell_refuses_a_port_the_tenant_took_first() {
    let tenant = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    tenant.set_only_v6(true).unwrap();
    tenant.set_reuse_address(true).unwrap();
    tenant
        .bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    tenant.listen(8).unwrap();
    let port = tenant.local_addr().unwrap().as_socket().unwrap().port();
    let error = listen(port).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");

    // Linux, the system of the cell, refuses `[::]` next to `0.0.0.0` on one port; BSD and macOS
    // let both bind.
    if cfg!(target_os = "linux") {
        let tenant = std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = tenant.local_addr().unwrap().port();
        let error = listen(port).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
    }
}

#[tokio::test]
async fn the_cell_listens_on_ipv6_and_ipv4_at_once() {
    let listener = listen(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let cell = Arc::new(Cell {
        reporter: Reporter::Dev,
        binding: Binding::generate().unwrap(),
    });
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        serve(listener, cell, Limits::CELL, async move {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });

    for address in ["127.0.0.1", "::1"] {
        let address = SocketAddr::new(address.parse().unwrap(), port);
        assert_eq!(
            call(address, "GET", "/healthz", b"").await.status,
            200,
            "{address}"
        );
    }

    stop.send(()).unwrap();
    task.await.unwrap();
}
