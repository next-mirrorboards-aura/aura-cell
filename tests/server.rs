//! Komórka przez prawdziwy TLS, z klientem jak weryfikator dzwoniącego: przypina klucz serwera
//! (SPKI z uzgodnienia TLS, którego podpis sprawdza), a ważności, wystawcy i nazwy certyfikatu nie
//! sprawdza; zaufanie niesie raport, który wiąże ten klucz z nonce.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aura_cell::binding::{Binding, SPKI_BYTES, nonce_data, tls_data};
use aura_cell::lease::Lease;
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

/// Najem komórek testu: pierwszy z wektorów FW-279.
fn lease() -> Lease {
    lease_at(0)
}

fn lease_at(at: usize) -> Lease {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("report-data.json")).unwrap();
    Lease::parse(vectors["vectors"][at]["lease_text"].as_str().unwrap()).unwrap()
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
            lease: lease(),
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
    call_on(
        TcpStream::connect(address).await.unwrap(),
        method,
        path,
        body,
    )
    .await
}

/// [`call`] na połączeniu `stream`, które już jest.
async fn call_on(stream: TcpStream, method: &str, path: &str, body: &[u8]) -> Answer {
    let (config, pin) = client(&[b"http/1.1"]);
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
    assert_eq!(info_json["protocol_version"], "6");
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
        [
            b"DEV\0".as_slice(),
            &tls_data(&lease(), &spki_of(&quote.spki), &nonce())
        ]
        .concat()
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
            [b"DEV\0".as_slice(), &nonce_data(&lease(), &nonce())].concat()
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
    let wanted = tls_data(&lease(), forged_key.spki(), &nonce());
    let body = serde_json::to_vec(&json!({ "nonce": STANDARD.encode(wanted) })).unwrap();
    let quote = call(cell.address, "POST", "/quote", &body).await.json();
    let report = decode(&quote["report"]);
    assert_eq!(report[4..], nonce_data(&lease(), &wanted));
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
        lease: lease(),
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

/// Raport wiąże najem komórki z jej ustawień: to raport tego najmu, a nie innego. Klient pytający
/// o inny najem (przekaźnik najemcy do komórki cudzego najmu) go nie przyjmie.
#[tokio::test]
async fn a_report_binds_the_lease_of_the_cell() {
    let cell = Running::start(Reporter::Dev).await;

    for bind_tls in [false, true] {
        let quote = call(cell.address, "POST", "/quote", &quote_body(Some(bind_tls))).await;
        let report = decode(&quote.json()["report"]);
        let (ours, theirs) = if bind_tls {
            (
                tls_data(&lease(), &spki_of(&quote.spki), &nonce()),
                tls_data(&lease_at(2), &spki_of(&quote.spki), &nonce()),
            )
        } else {
            (
                nonce_data(&lease(), &nonce()),
                nonce_data(&lease_at(2), &nonce()),
            )
        };
        assert_eq!(report[4..], ours, "bind_tls {bind_tls}");
        assert_ne!(report[4..], theirs, "bind_tls {bind_tls}");
    }

    cell.stop().await;
}

/// Najdłuższe czekanie na wiersz nadzorcy albo koniec jego stderr: kończy tylko test, który
/// zawisł; zwykle przychodzą po milisekundach.
const HUNG: Duration = Duration::from_secs(30);

/// Nadzorca zaraz po starcie: proces, dziennik, port z wiersza `holding the port` (kanał zamyka
/// się z końcem stderr) i wątek, który czyta stderr.
struct Spawned {
    process: std::process::Child,
    log: Arc<Mutex<String>>,
    holding: std::sync::mpsc::Receiver<Option<u16>>,
    reader: std::thread::JoinHandle<()>,
}

/// Nadzorca komórki (`aura-cell` bez argumentów) jako proces, na porcie od systemu, z dziennikiem
/// z jego stderr i stderr jego części roboczych.
struct Supervised {
    process: std::process::Child,
    port: u16,
    log: Arc<Mutex<String>>,
}

impl Supervised {
    /// Nadzorca komórki dev najmu `lease`.
    fn start(lease: &str) -> Supervised {
        Supervised::with(&[("AURA_CELL_DEV", "1"), ("AURA_CELL_LEASE", lease)])
    }

    /// Nadzorca komórki z raportami configfs-tsm: tu go nie ma, więc każda część robocza pada
    /// zaraz po starcie, a nadzorca (który configfs nie otwiera) trzyma port.
    fn failing() -> Supervised {
        Supervised::with(&[("AURA_CELL_LEASE", &lease().to_string())])
    }

    /// `AURA_CELL_PORT=0`: port daje system nadzorcy, który go wiąże i zgłasza w wierszu
    /// `holding the port`; test nigdy nie trzyma numeru portu, którego nikt nie związał.
    fn with(environment: &[(&str, &str)]) -> Supervised {
        let Spawned {
            mut process,
            log,
            holding,
            ..
        } = Supervised::spawn(environment);
        // Nadzorca, który kończy się przed tym wierszem, zamyka stderr, a z nim kanał.
        let port = match holding.recv_timeout(HUNG) {
            Ok(Some(port)) => port,
            outcome => {
                stop(&mut process);
                panic!(
                    "the supervisor did not hold a port ({outcome:?}):\n{}",
                    log.lock().unwrap()
                )
            }
        };

        Supervised { process, port, log }
    }

    /// Nadzorca na porcie od systemu z wątkiem, który czyta jego stderr do dziennika i podaje
    /// port z wiersza `holding the port`.
    fn spawn(environment: &[(&str, &str)]) -> Spawned {
        let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
            .env_clear()
            .envs(environment.iter().copied())
            .env("AURA_CELL_PORT", "0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let log = Arc::new(Mutex::new(String::new()));
        let stderr = process.stderr.take().unwrap();
        let written = Arc::clone(&log);
        let (held, holding) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            use std::io::BufRead;
            for line in io::BufReader::new(stderr).lines().map_while(Result::ok) {
                if line.contains("holding the port") {
                    let port = line
                        .split("port=")
                        .nth(1)
                        .and_then(|port| port.split_whitespace().next()?.parse::<u16>().ok());
                    let _ = held.send(port);
                }
                let mut log = written.lock().unwrap();
                log.push_str(&line);
                log.push('\n');
            }
        });

        Spawned {
            process,
            log,
            holding,
            reader,
        }
    }

    fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// Części robocze, które nadzorca uruchomił, po kolei.
    fn workers(&self) -> Vec<i32> {
        self.log
            .lock()
            .unwrap()
            .lines()
            .filter(|line| line.contains("worker started"))
            .filter_map(|line| {
                line.split("pid=")
                    .nth(1)?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
            .collect()
    }

    /// Czeka, aż będzie `count` części roboczych.
    async fn wait_workers(&self, count: usize) {
        for _ in 0..1000 {
            if self.workers().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "{} workers, not {count}:\n{}",
            self.workers().len(),
            self.log.lock().unwrap()
        );
    }

    /// Czeka, aż komórka odpowie na `/healthz`.
    async fn healthy(&self) {
        for _ in 0..500 {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(self.address()))
                    .await
                && let Ok(answer) = tokio::time::timeout(
                    Duration::from_secs(2),
                    call_on(stream, "GET", "/healthz", b""),
                )
                .await
            {
                assert_eq!(answer.status, 200);
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the cell never answered:\n{}", self.log.lock().unwrap());
    }

    fn signal(&self, pid: i32, signal: rustix::process::Signal) {
        rustix::process::kill_process(rustix::process::Pid::from_raw(pid).unwrap(), signal)
            .unwrap();
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        stop(&mut self.process);
    }
}

/// Zatrzymuje nadzorcę `process`: SIGTERM, żeby zakończył też część roboczą (SIGKILL zostawiłby
/// ją sierotą z gniazdem i z końcem stderr nadzorcy), a SIGKILL dopiero po czasie nadzorcy na
/// zatrzymanie.
fn stop(process: &mut std::process::Child) {
    if let Ok(Some(_)) = process.try_wait() {
        return;
    }
    let pid = rustix::process::Pid::from_raw(process.id() as i32).unwrap();
    let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
    let deadline =
        std::time::Instant::now() + aura_cell::supervisor::STOP_TIMEOUT + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if let Ok(Some(_)) = process.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = process.kill();
    let _ = process.wait();
}

/// Czy port jest zajęty dla gniazda `domain` (`only_v6` dla IPv6) z `SO_REUSEADDR` i, gdy
/// `reuse_port`, z `SO_REUSEPORT` tego samego użytkownika.
fn taken(port: u16, v6: Option<bool>, reuse_port: bool) -> bool {
    use socket2::{Domain, Socket, Type};
    let (domain, address) = match v6 {
        None => (Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], port))),
        Some(_) => (
            Domain::IPV6,
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
        ),
    };
    let socket = Socket::new(domain, Type::STREAM, None).unwrap();
    if let Some(only) = v6 {
        socket.set_only_v6(only).unwrap();
    }
    socket.set_reuse_address(true).unwrap();
    if reuse_port {
        rustix::net::sockopt::set_socket_reuseport(&socket, true).unwrap();
    }
    match socket.bind(&address.into()).and_then(|()| socket.listen(1)) {
        Ok(()) => false,
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => true,
        Err(error) => panic!("bind {address}: {error}"),
    }
}

/// Po awarii części roboczej port zostaje przy nadzorcy przez całą przerwę: nikt obok (IPv4,
/// IPv6 osobno i dual-stack, także z `SO_REUSEPORT` tego samego użytkownika) go nie zwiąże.
/// Połączenie z przerwy czeka w kolejce gniazda i obsługuje je nowa część robocza. SIGTERM kończy
/// nadzorcę i część roboczą.
#[tokio::test(flavor = "multi_thread")]
async fn the_port_stays_with_the_supervisor_while_its_worker_comes_back() {
    let mut cell = Supervised::start(&lease().to_string());
    cell.healthy().await;
    cell.wait_workers(1).await;
    let first = cell.workers()[0];

    cell.signal(first, rustix::process::Signal::KILL);
    let mut waiting = None;
    let mut checks = 0;
    while cell.workers().len() < 2 {
        for (v6, reuse_port) in [
            (None, false),
            (Some(true), false),
            (Some(false), false),
            (None, true),
            (Some(false), true),
        ] {
            assert!(
                taken(cell.port, v6, reuse_port),
                "the port is free in the break (v6 {v6:?}, reuse_port {reuse_port})"
            );
        }
        if waiting.is_none() {
            waiting = Some(TcpStream::connect(cell.address()).await.unwrap());
        }
        checks += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(checks > 0, "no check in the break");

    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        call_on(
            waiting.expect("a connection in the break"),
            "GET",
            "/healthz",
            b"",
        ),
    )
    .await
    .expect("an answer to the connection made in the break");
    assert_eq!(answer.status, 200, "the connection made in the break");

    // Nadzorca przekazuje SIGTERM części roboczej, więc obie kończą się od razu, a nie po czasie
    // nadzorcy na zatrzymanie (10 s) i SIGKILL.
    let second = cell.workers()[1];
    cell.signal(cell.process.id() as i32, rustix::process::Signal::TERM);
    let mut status = None;
    for _ in 0..300 {
        status = cell.process.try_wait().unwrap();
        if status.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let status = status.unwrap_or_else(|| {
        panic!(
            "the supervisor did not stop in 3 s:\n{}",
            cell.log.lock().unwrap()
        )
    });
    assert!(status.success(), "{status:?}\n{}", cell.log.lock().unwrap());
    assert!(
        !cell.log.lock().unwrap().contains("did not stop"),
        "{}",
        cell.log.lock().unwrap()
    );
    assert!(
        rustix::process::test_kill_process(rustix::process::Pid::from_raw(second).unwrap())
            .is_err(),
        "the worker outlived its supervisor"
    );
}

/// Część robocza, która pada od razu (tu: brak configfs-tsm), wraca coraz rzadziej: w 2 s najwyżej
/// kilka startów, a nie pętla.
#[tokio::test]
async fn a_worker_that_fails_at_once_comes_back_ever_slower() {
    let cell = Supervised::failing();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let starts = cell.workers().len();
    assert!(
        (3..=6).contains(&starts),
        "{starts} starts in 2 s:\n{}",
        cell.log.lock().unwrap()
    );
}

/// Nadzorca ze złą konfiguracją kończy się błędem, zanim związał port i uruchomił część roboczą.
#[test]
fn a_supervisor_of_a_bad_configuration_ends_before_it_holds_the_port() {
    for (what, environment) in [
        ("no lease", vec![("AURA_CELL_DEV", "1")]),
        (
            "a bad lease",
            vec![("AURA_CELL_DEV", "1"), ("AURA_CELL_LEASE", "not a lease")],
        ),
        (
            "a bad source",
            vec![("AURA_CELL_DEV", "2"), ("AURA_CELL_LEASE", "LEASE")],
        ),
    ] {
        let lease = lease().to_string();
        let environment: Vec<(&str, &str)> = environment
            .into_iter()
            .map(|(name, value)| {
                (
                    name,
                    if value == "LEASE" {
                        lease.as_str()
                    } else {
                        value
                    },
                )
            })
            .collect();
        let Spawned {
            mut process,
            log,
            holding,
            reader,
        } = Supervised::spawn(&environment);
        // Koniec stderr zamyka kanał: nadzorca skończył się bez wiersza `holding the port`.
        let held = holding.recv_timeout(HUNG);
        if held != Err(std::sync::mpsc::RecvTimeoutError::Disconnected) {
            stop(&mut process);
        }
        let status = process.wait().unwrap();
        reader.join().unwrap();
        let log = log.lock().unwrap().clone();
        assert_eq!(
            held,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
            "{what}: it held a port or did not end\n{log}"
        );
        assert!(!status.success(), "{what}: {status:?}\n{log}");
        assert!(
            !log.contains("worker started"),
            "{what}: a worker started\n{log}"
        );
    }
}

/// Część robocza z `AURA_CELL_PORT=0` odmawia: port od systemu zna tylko nadzorca, który podaje
/// częściom roboczym port związany.
#[test]
fn a_worker_refuses_the_port_of_the_system() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
        .arg("serve")
        .env_clear()
        .env("AURA_CELL_DEV", "1")
        .env("AURA_CELL_LEASE", lease().to_string())
        .env("AURA_CELL_PORT", "0")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("AURA_CELL_PORT is 0: a worker gets the bound port from its supervisor"),
        "{stderr}"
    );
}

/// Część robocza nie wiąże portu sama: bez nasłuchującego gniazda TCP na swoim porcie jako stdin
/// się nie uruchamia.
#[test]
fn a_worker_without_the_socket_of_its_supervisor_does_not_start() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let file = tempfile::tempfile().unwrap();
    // Gniazdo UDP na tym samym porcie: adres się zgadza, typ nie.
    let datagram = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();

    for (what, stdin, expected_port) in [
        ("no socket", std::process::Stdio::null(), port),
        ("a file", std::process::Stdio::from(file), port),
        (
            "a socket on another port",
            std::process::Stdio::from(std::os::fd::OwnedFd::from(other)),
            port,
        ),
        (
            "a datagram socket on the port",
            std::process::Stdio::from(std::os::fd::OwnedFd::from(datagram)),
            port,
        ),
    ] {
        let mut worker = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
            .arg("serve")
            .env_clear()
            .env("AURA_CELL_DEV", "1")
            .env("AURA_CELL_LEASE", lease().to_string())
            .env("AURA_CELL_PORT", expected_port.to_string())
            .stdin(stdin)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Część robocza, która przyjęła złe gniazdo, nie kończy się sama: po 5 s to porażka.
        let mut status = None;
        for _ in 0..500 {
            status = worker.try_wait().unwrap();
            if status.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if status.is_none() {
            worker.kill().unwrap();
            worker.wait().unwrap();
        }
        assert!(
            status.is_some_and(|status| !status.success()),
            "{what}: the worker started"
        );
    }
    drop(listener);
}

/// Sonda słyszy część roboczą, a nie samą kolejkę gniazda: port trzymany przez nadzorcę bez części
/// roboczej i gniazdo, które nikogo nie przyjmuje, to NotReady w czasie sondy.
#[tokio::test(flavor = "multi_thread")]
async fn the_probe_hears_a_worker_and_not_a_held_socket() {
    use aura_cell::ready::{HEALTHZ_TIMEOUT, ReadyError, healthz};

    let cell = Supervised::start(&lease().to_string());
    cell.healthy().await;
    let port = cell.port;
    tokio::task::spawn_blocking(move || healthz(port, HEALTHZ_TIMEOUT))
        .await
        .unwrap()
        .unwrap();

    let failing = Supervised::failing();
    failing.wait_workers(1).await;
    let port = failing.port;
    let started = std::time::Instant::now();
    let answer = tokio::task::spawn_blocking(move || healthz(port, HEALTHZ_TIMEOUT))
        .await
        .unwrap();
    assert!(matches!(answer, Err(ReadyError::Silent(_))), "{answer:?}");
    assert!(
        started.elapsed() < HEALTHZ_TIMEOUT * 3,
        "{:?}",
        started.elapsed()
    );

    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let answer = tokio::task::spawn_blocking(move || healthz(port, HEALTHZ_TIMEOUT))
        .await
        .unwrap();
    assert!(matches!(answer, Err(ReadyError::Silent(_))), "{answer:?}");
    drop(held);
}

/// Na Linuksie: część robocza pada pierwsza przy braku pamięci, a cała sonda przechodzi z
/// nadzorcą jako rodzicem.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_worker_goes_first_when_memory_runs_out_and_the_whole_probe_passes() {
    let cell = Supervised::start(&lease().to_string());
    cell.healthy().await;
    cell.wait_workers(1).await;
    let worker = cell.workers()[0];
    let adj = std::fs::read_to_string(format!("/proc/{worker}/oom_score_adj")).unwrap();
    assert_eq!(adj.trim(), "1000");

    let (port, supervisor) = (cell.port, cell.process.id());
    tokio::task::spawn_blocking(move || {
        aura_cell::ready::ready(Path::new("/proc"), port, supervisor)
    })
    .await
    .unwrap()
    .unwrap();
}

/// Sonda przechodzi tylko na 200: inna odpowiedź części roboczej, choćby z poprawnym TLS, to
/// NotReady.
#[test]
fn only_an_answer_of_200_is_healthy() {
    use aura_cell::ready::{HEALTHZ_TIMEOUT, ReadyError, healthz};
    use std::io::{Read, Write};

    let config = Arc::new(Binding::generate().unwrap().server_config().unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") && tls.read(&mut byte).unwrap() == 1 {
            request.push(byte[0]);
        }
        tls.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });

    let answer = healthz(port, HEALTHZ_TIMEOUT * 5);
    assert!(matches!(answer, Err(ReadyError::Silent(_))), "{answer:?}");
    server.join().unwrap();
}

/// SPKI z odpowiedzi jako klucz P-384 o stałej długości.
fn spki_of(spki: &[u8]) -> [u8; SPKI_BYTES] {
    spki.try_into().expect("an SPKI of a P-384 key")
}
