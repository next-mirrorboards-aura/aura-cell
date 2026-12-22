//! Komórka przez prawdziwy TLS, z klientem jak weryfikator dzwoniącego: przypina klucz serwera
//! (SPKI z uzgodnienia TLS, którego podpis sprawdza), a ważności, wystawcy i nazwy certyfikatu nie
//! sprawdza; zaufanie niesie raport, który wiąże ten klucz z nonce. Domenę sekretów sprawdza
//! z atrapą strażnika na drugim końcu łącza i atrapą klucza oferty. Tylko Linux: serwer komórki
//! i łącze ze strażnikiem (`SOCK_SEQPACKET`) są tylko na Linuksie.

#![cfg(target_os = "linux")]

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::os::fd::OwnedFd;

use aura_cell::binding::Binding;
use aura_cell::guard_link::GuardLink;
use aura_cell::inbox::Inbox;
use aura_cell::link::{
    self, Deliver, GuardStage, MAX_FRAME, Outcome, Ready, RefusalCode, ToGuard, ToServe,
};
use aura_cell::report::{Configfs, Reporter, Tsm};
use aura_cell::secrets::{
    OFFER_LIFETIME, OfferKey, OpenRefusal, Opened, Opener, Package, Recipient,
};
use aura_cell::server::{
    Cell, Limits, MAX_PROBES_PER_SOURCE, NOT_READY, NOT_STARTED, PROBE_CONNECTION, PROBE_OK,
    READY_PATH, STARTED_PATH, listen, listen_probe, serve,
};
use aura_cell::source::PodAddresses;
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::{SPKI_BYTES, Service, nonce_data, secrets_data, tls_data};
use aura_chain_sdk::secrets::SenderKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use mirrorboards_chain_sdk::envelope::Suite;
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
use zeroize::Zeroizing;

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
    /// Port sondy `serve`.
    probe: SocketAddr,
    link: Arc<GuardLink>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

/// Atrapa klucza oferty: pakiet to `klucz publiczny ‖ klucz stanu ‖ u64be czas ‖ u64be
/// wysokość`; otwiera się tylko dla swojego klucza i odbiorcy z usługą [`SERVICE`].
#[derive(Debug)]
struct FakeKey([u8; 32]);

impl OfferKey for FakeKey {
    fn public(&self) -> [u8; 32] {
        self.0
    }

    fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal> {
        let package: &[u8; 80] = package
            .try_into()
            .map_err(|_| OpenRefusal::Kept(Package::Format))?;
        if package[..32] != self.0 {
            return Err(OpenRefusal::Kept(Package::Decrypt));
        }
        if recipient.service.as_str() != SERVICE {
            return Err(OpenRefusal::Kept(Package::RecipientGuard));
        }
        let mut key = Box::new(Zeroizing::new([0; 32]));
        key.copy_from_slice(&package[32..64]);
        Ok(Opened {
            key,
            issued_at: u64::from_be_bytes(package[64..72].try_into().unwrap()),
            min_height: u64::from_be_bytes(package[72..80].try_into().unwrap()),
        })
    }
}

/// Atrapa źródła kluczy ofert: kolejne klucze to bajty 1, 2, 3…
#[derive(Debug, Default)]
struct FakeOpener(std::sync::atomic::AtomicU8);

impl Opener for FakeOpener {
    fn generate(&self) -> Box<dyn OfferKey> {
        let next = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        Box::new(FakeKey([next; 32]))
    }
}

/// Usługa strażnika w testach.
const SERVICE: &str = "mania/echo";

/// Klucz nadawcy sekretów strażników testów: klucz publiczny ziarna [`SENDER_SEED`].
const SENDER: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

/// Ziarno klucza podpisu nadawcy [`SENDER`].
const SENDER_SEED: [u8; 32] = [9; 32];

/// Klucz nadawcy w testach: [`SENDER`].
fn sender() -> SenderKey {
    SenderKey::from_bytes(
        ed25519_consensus::SigningKey::from(SENDER_SEED)
            .verification_key()
            .to_bytes(),
    )
    .unwrap()
}

/// Klucz stanu w pakietach testów.
const STATE_KEY: [u8; 32] = [0x5e; 32];

/// Pakiet atrapy dla klucza oferty `public`.
fn package(public: &[u8]) -> Vec<u8> {
    [
        public,
        &STATE_KEY[..],
        &1_766_300_000u64.to_be_bytes()[..],
        &5u64.to_be_bytes()[..],
    ]
    .concat()
}

/// Stan strażnika tego najmu w etapie `stage`.
fn ready(stage: GuardStage) -> Ready {
    Ready {
        stage,
        service: Service::parse(SERVICE).unwrap(),
        config_hash: [4; 32],
        lease: lease(),
        sender: sender(),
        epoch: 1,
    }
}

/// Katalog stanu i katalog tokenu jednego strażnika; znikają z nim.
struct GuardDirectories {
    state: tempfile::TempDir,
    tokens: tempfile::TempDir,
}

impl GuardDirectories {
    fn new() -> GuardDirectories {
        GuardDirectories {
            state: tempfile::tempdir().unwrap(),
            tokens: tempfile::tempdir().unwrap(),
        }
    }

    /// Pełna konfiguracja strażnika poza najmem: węzły, których strażnik bez klucza stanu nie pyta,
    /// usługa [`SERVICE`], nadawca [`SENDER`] i usługa manifestu, którą podaje provider.
    fn variables(&self) -> Vec<(String, String)> {
        let path = |path: &Path| path.to_str().unwrap().to_owned();
        [
            ("AURA_CELL_MANIFEST_SERVICE", "echo".to_owned()),
            ("AURA_GUARD_AURA", "127.0.0.1:9".to_owned()),
            ("AURA_GUARD_AURA_RPC", "127.0.0.1:9".to_owned()),
            ("AURA_GUARD_CHECKPOINT_HEIGHT", "3".to_owned()),
            ("AURA_GUARD_CHECKPOINT_HASH", "01".repeat(32)),
            ("AURA_GUARD_CHAIN", "127.0.0.1:9".to_owned()),
            ("AURA_GUARD_CHAIN_ID", "mirrorboards-test".to_owned()),
            ("AURA_GUARD_INSTALLATION", "aura-test".to_owned()),
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:9".to_owned()),
            ("AURA_GUARD_WORKLOAD_DIGEST", "5e".repeat(32)),
            ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo".to_owned()),
            ("AURA_GUARD_CATALOG_VERSION", "1".to_owned()),
            ("AURA_GUARD_SERVICE_IDENTITY", SERVICE.to_owned()),
            ("AURA_GUARD_STATE", path(self.state.path())),
            ("AURA_GUARD_SENDER", SENDER.to_owned()),
            ("AURA_GUARD_EPOCH", "1".to_owned()),
            (
                "KOREA_CALLER_GUARD_TOKEN_FILE",
                path(&self.tokens.path().join("token")),
            ),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
    }
}

/// Pełna koperta strażnika testów ma każdą wartość w jej jedynym zapisie
/// (`cell::guard_envelope::check_values` z SDK, którym sprawdza ją strażnik przy starcie):
/// inaczej testy z prawdziwym strażnikiem sprawdzałyby odmowę zapisu, nie to, co mówią.
#[test]
fn the_envelope_of_the_guard_of_the_tests_is_in_its_one_form() {
    let directories = GuardDirectories::new();
    let variables = directories.variables();
    aura_chain_sdk::cell::guard_envelope::check_values(
        variables
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )
    .unwrap();
}

/// Atrapa strażnika na końcu łącza `end`: wypycha `states` po kolei (każdy następny po dostawie)
/// i na każdą dostawę odpowiada `answer`; dostawy idą do `taken`.
struct FakeGuard {
    taken: std::sync::mpsc::Receiver<Deliver>,
    thread: std::thread::JoinHandle<()>,
}

impl FakeGuard {
    fn start(
        end: OwnedFd,
        states: Vec<Ready>,
        answer: impl Fn(&Deliver) -> Option<Outcome> + Send + 'static,
    ) -> FakeGuard {
        let (give, taken) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let push = |state: &Ready| {
                let frame = link::encode_to_serve(&ToServe::Ready(Box::new(state.clone())));
                rustix::net::send(&end, &frame, rustix::net::SendFlags::empty()).unwrap();
            };
            let mut states = states.into_iter();
            if let Some(state) = states.next() {
                push(&state);
            }
            let mut buffer = [0; MAX_FRAME];
            while let Ok(length) =
                rustix::net::recv(&end, &mut buffer, rustix::net::RecvFlags::empty())
                && length.0 > 0
            {
                let ToGuard::Deliver(deliver) = link::decode_to_guard(&buffer[..length.0]).unwrap();
                if let Some(outcome) = answer(&deliver) {
                    let frame = link::encode_to_serve(&ToServe::Answer(link::Answer {
                        id: deliver.id,
                        outcome,
                    }));
                    rustix::net::send(&end, &frame, rustix::net::SendFlags::empty()).unwrap();
                }
                if let Some(state) = states.next() {
                    push(&state);
                }
                if give.send(deliver).is_err() {
                    break;
                }
            }
        });
        FakeGuard { taken, thread }
    }
}

/// Podaje komórce łącze generacji `generation` z atrapą strażnika i czeka, aż `serve` zobaczy
/// pierwszy stan.
async fn link_guard(
    cell: &Running,
    generation: u64,
    states: Vec<Ready>,
    answer: impl Fn(&Deliver) -> Option<Outcome> + Send + 'static,
) -> FakeGuard {
    let (serve_end, guard_end) = aura_cell::control::pair().unwrap();
    let pushes = !states.is_empty();
    let guard = FakeGuard::start(guard_end, states, answer);
    cell.link.relink(generation, serve_end).unwrap();
    let mut state = cell.link.state();
    state
        .wait_for(|linked| {
            linked.as_ref().is_some_and(|linked| {
                linked.generation == generation && (linked.ready.is_some() || !pushes)
            })
        })
        .await
        .unwrap();
    guard
}

/// Najem komórek testu: pierwszy z wektorów FW-279.
fn lease() -> Lease {
    lease_at(0)
}

fn lease_at(at: usize) -> Lease {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../aura-chain-sdk/aura/attestation/testdata/report-data.json"
    ))
    .unwrap();
    Lease::parse(vectors["vectors"][at]["lease_text"].as_str().unwrap()).unwrap()
}

/// Limity komórki w testach: port sondy przyjmuje pętlę zwrotną, z której pytają testy.
const TESTS: Limits = Limits {
    pod_probes: true,
    ..Limits::CELL
};

impl Running {
    async fn start(reporter: Reporter) -> Running {
        Running::start_with(reporter, TESTS).await
    }

    /// Komórka testu, której domena sekretów przyjmuje pętlę zwrotną.
    async fn for_secrets() -> Running {
        Running::start_with(
            Reporter::Dev,
            Limits {
                pod_secrets: true,
                ..TESTS
            },
        )
        .await
    }

    async fn start_with(reporter: Reporter, limits: Limits) -> Running {
        Running::start_opening(reporter, limits, Arc::new(FakeOpener::default())).await
    }

    /// Komórka testu z kluczami ofert z `opener`.
    async fn start_opening(reporter: Reporter, limits: Limits, opener: Arc<dyn Opener>) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let probe = listen_probe(0).unwrap();
        let probe_address = SocketAddr::from(([127, 0, 0, 1], probe.local_addr().unwrap().port()));
        let link = Arc::new(GuardLink::default());
        let inbox = Arc::new(Inbox::new(Arc::clone(&link), opener));
        tokio::spawn(Arc::clone(&inbox).follow());
        let cell = Arc::new(Cell {
            reporter,
            binding: Binding::generate().unwrap(),
            lease: lease(),
            inbox,
            pod: PodAddresses::default(),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            serve(listener, probe, cell, limits, async move {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });

        Running {
            address,
            probe: probe_address,
            link,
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

/// Odpowiedź portu sondy `probe` na bajty `request`: status z wiersza statusu (`None` bez
/// odpowiedzi) i ciało; `serve` zamyka połączenie po odpowiedzi.
async fn ask_raw(probe: SocketAddr, request: &[u8]) -> (Option<u16>, String) {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(probe))
        .await
        .expect("serve takes the connection of the probe")
        .unwrap();
    let _ = stream.write_all(request).await;
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
        .await
        .expect("serve closes the probe");
    let answer = String::from_utf8(answer).unwrap();
    let Some((head, body)) = answer.split_once("\r\n\r\n") else {
        assert!(answer.is_empty(), "{answer:?}");
        return (None, String::new());
    };
    let status = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok());
    (status, body.to_owned())
}

/// `GET path` na porcie sondy `probe`, jak sonda `httpGet` kubeleta.
async fn ask(probe: SocketAddr, path: &str) -> (Option<u16>, String) {
    ask_raw(
        probe,
        format!("GET {path} HTTP/1.1\r\nHost: cell\r\nUser-Agent: kube-probe/1.34\r\n\r\n")
            .as_bytes(),
    )
    .await
}

/// Odpowiedź `serve` na sondę gotowości: `ok` albo powód z 503 bez przedrostka [`NOT_READY`].
async fn readiness(cell: &Running) -> String {
    match ask(cell.probe, READY_PATH).await {
        (Some(200), body) => {
            assert_eq!(body, PROBE_OK);
            body
        }
        (Some(503), body) => body
            .strip_prefix(NOT_READY)
            .unwrap_or_else(|| panic!("{body:?}"))
            .to_owned(),
        other => panic!("{other:?}"),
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

/// `POST /secrets` z pakietem `package` jako `application/octet-stream`.
async fn deliver(address: SocketAddr, package: &[u8]) -> Answer {
    call_typed(
        TcpStream::connect(address).await.unwrap(),
        "POST",
        "/secrets",
        Some("application/octet-stream"),
        package,
    )
    .await
}

/// [`call`] na połączeniu `stream`, które już jest.
async fn call_on(stream: TcpStream, method: &str, path: &str, body: &[u8]) -> Answer {
    call_typed(stream, method, path, None, body).await
}

/// [`call_on`] z nagłówkiem `Content-Type` `content_type`.
async fn call_typed(
    stream: TcpStream,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Answer {
    let (config, pin) = client(&[b"http/1.1"]);
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("aura-cell").unwrap(), stream)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);

    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, "aura-cell");
    if let Some(content_type) = content_type {
        request = request.header(http::header::CONTENT_TYPE, content_type);
    }
    let request = request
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

fn secrets_quote() -> Vec<u8> {
    serde_json::to_vec(&json!({ "nonce": STANDARD.encode(nonce()), "secrets": true })).unwrap()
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
        [
            "guard",
            "protocol_version",
            "tee_platform",
            "tls_public_key"
        ]
    );
    assert_eq!(info_json["guard"], Value::Null, "no guard yet");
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
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{good}","bind_tls":"yes"}}"#).into_bytes(),
            400,
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"{".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"{}".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
        ),
        (
            "POST",
            "/quote",
            b"".to_vec(),
            400,
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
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
        ("GET", "/secrets", Vec::new(), 405, "method not allowed"),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{good}","bind_tls":true,"secrets":true}}"#).into_bytes(),
            400,
            "a report binds the TLS key or secrets, not both",
        ),
        (
            "POST",
            "/quote",
            format!(r#"{{"nonce":"{good}","secrets":true}}"#).into_bytes(),
            403,
            "the secrets domain is not for the pod itself",
        ),
        (
            "POST",
            "/secrets",
            Vec::new(),
            403,
            "the secrets domain is not for the pod itself",
        ),
        ("GET", "/", Vec::new(), 404, "not found"),
        ("GET", "/quote/", Vec::new(), 404, "not found"),
        // Sondy pytają port sondy, nie TLS.
        ("GET", "/healthz", Vec::new(), 404, "not found"),
        ("GET", "/readyz", Vec::new(), 404, "not found"),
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

/// Port sondy: `GET /started` i `GET /ready` dają 200 `ok` albo 503 z jednym zdaniem z listy,
/// dosłownie (bez końca wiersza); inne ścieżki 404, inne metody 405. Sonda startu daje 200, gdy
/// `serve` ma łącze ze strażnikiem: po końcu łącza 503, po nowym łączu znowu 200.
#[tokio::test]
async fn the_probe_port_answers_both_paths() {
    let cell = Running::start(Reporter::Dev).await;
    assert_eq!(
        ask(cell.probe, STARTED_PATH).await,
        (Some(503), "the cell has not started: no guard".to_owned())
    );
    assert_eq!(NOT_STARTED, "the cell has not started: no guard");
    assert_eq!(
        ask(cell.probe, READY_PATH).await,
        (Some(503), "the cell is not ready: no guard".to_owned())
    );

    let guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;
    assert_eq!(
        ask(cell.probe, STARTED_PATH).await,
        (Some(200), "ok".to_owned())
    );
    assert_eq!(
        ask(cell.probe, READY_PATH).await,
        (
            Some(503),
            "the cell is not ready: the guard holds no state key".to_owned()
        )
    );

    // Strażnik pada: koniec łącza (tu łącze generacji 2, którego strażnik od razu znika) to 503
    // sondy startu, nowe łącze (Relink) to znowu 200.
    drop(guard.taken);
    let mut state = cell.link.state();
    let (serve_end, guard_end) = aura_cell::control::pair().unwrap();
    drop(guard_end);
    cell.link.relink(2, serve_end).unwrap();
    state.wait_for(Option::is_none).await.unwrap();
    guard.thread.join().unwrap();
    assert_eq!(
        ask(cell.probe, STARTED_PATH).await,
        (Some(503), NOT_STARTED.to_owned())
    );
    let _second = link_guard(&cell, 3, vec![ready(GuardStage::Serving)], |_| None).await;
    assert_eq!(
        ask(cell.probe, STARTED_PATH).await,
        (Some(200), "ok".to_owned())
    );
    assert_eq!(
        ask(cell.probe, READY_PATH).await,
        (Some(200), "ok".to_owned())
    );

    for (request, status) in [
        (&b"GET /healthz HTTP/1.1\r\nHost: c\r\n\r\n"[..], 404),
        (b"GET /readyz HTTP/1.1\r\nHost: c\r\n\r\n", 404),
        (b"GET /info HTTP/1.1\r\nHost: c\r\n\r\n", 404),
        (b"GET /ready/ HTTP/1.1\r\nHost: c\r\n\r\n", 404),
        (b"GET /READY HTTP/1.1\r\nHost: c\r\n\r\n", 404),
        (
            b"POST /ready HTTP/1.1\r\nHost: c\r\nContent-Length: 2\r\n\r\nok",
            405,
        ),
        (b"HEAD /started HTTP/1.1\r\nHost: c\r\n\r\n", 405),
        (b"PUT /started HTTP/1.1\r\nHost: c\r\n\r\n", 405),
    ] {
        let (got, _) = ask_raw(cell.probe, request).await;
        assert_eq!(got, Some(status), "{:?}", String::from_utf8_lossy(request));
    }

    cell.stop().await;
}

/// Żadna odpowiedź portu sondy nie jest przekierowaniem: kubelet bierze 3xx za sukces.
#[tokio::test]
async fn no_answer_of_the_probe_port_is_a_redirect() {
    let cell = Running::start(Reporter::Dev).await;
    let long = format!("GET /{} HTTP/1.1\r\nHost: c\r\n\r\n", "a".repeat(10_000));
    let requests: Vec<Vec<u8>> = [
        "GET /started HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET /ready HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET //ready HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET /ready?x=1 HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET http://cell/ready HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET /ready HTTP/1.0\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: c\r\n\r\n",
        "CONNECT cell:792 HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: c\r\n\r\n",
        "GET /ready HTTP/2.0\r\n\r\n",
        "nonsense\r\n\r\n",
        long.as_str(),
    ]
    .iter()
    .map(|request| request.as_bytes().to_vec())
    .collect();
    for request in requests {
        let (status, body) = ask_raw(cell.probe, &request).await;
        assert!(
            !status.is_some_and(|status| (300..400).contains(&status)),
            "{status:?} {body:?} for {:?}",
            String::from_utf8_lossy(&request[..request.len().min(40)])
        );
    }

    cell.stop().await;
}

/// Port sondy zamyka od razu połączenia z samego poda (najemca; tu pętla zwrotna), zanim cokolwiek
/// przeczyta: komórka bez `pod_probes` nie odpowiada pętli zwrotnej niczym.
#[tokio::test]
async fn the_probe_port_closes_on_the_pod() {
    let cell = Running::start_with(Reporter::Dev, Limits::CELL).await;
    let _guard = link_guard(&cell, 1, vec![ready(GuardStage::Serving)], |_| None).await;
    for probe in [
        cell.probe,
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, cell.probe.port())),
    ] {
        assert_eq!(
            ask(probe, STARTED_PATH).await,
            (None, String::new()),
            "{probe}"
        );
    }

    cell.stop().await;
}

/// Port sondy ma własny limit rozmów: ponad [`MAX_PROBES_PER_SOURCE`] milczących połączeń
/// z jednego źródła kolejne `serve` zamyka od razu, bez odpowiedzi; milczące kończą się po
/// [`PROBE_CONNECTION`], a ruch TLS na porcie komórki idzie przez cały czas.
#[tokio::test]
async fn the_probe_port_takes_few_connections_at_once() {
    let cell = Running::start(Reporter::Dev).await;
    let mut silent = Vec::new();
    for _ in 0..MAX_PROBES_PER_SOURCE {
        silent.push(TcpStream::connect(cell.probe).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let begun = std::time::Instant::now();
    assert_eq!(ask(cell.probe, STARTED_PATH).await, (None, String::new()));
    assert!(begun.elapsed() < PROBE_CONNECTION / 2, "closed at once");
    assert_eq!(
        call(cell.address, "GET", "/info", b"").await.status,
        200,
        "TLS next to the probes"
    );

    tokio::time::sleep(PROBE_CONNECTION + Duration::from_millis(200)).await;
    assert_eq!(ask(cell.probe, STARTED_PATH).await.0, Some(503));
    drop(silent);

    cell.stop().await;
}

#[tokio::test]
async fn a_silent_connection_holds_no_one_else() {
    let cell = Running::start(Reporter::Dev).await;

    let _silent: Vec<TcpStream> = silent_connections(cell.address, 8).await;
    let answer = tokio::time::timeout(
        Duration::from_secs(5),
        call(cell.address, "GET", "/info", b""),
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
        ..TESTS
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
        ..TESTS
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
    tls.write_all(b"GET /info HTTP/1.1\r\nhost: aura-cell\r\n\r\nGET /info HTTP/1.1\r\nhost: aura-cell\r\n\r\n")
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
        inbox: Arc::new(Inbox::new(
            Arc::new(GuardLink::default()),
            Arc::new(FakeOpener::default()),
        )),
        pod: PodAddresses::default(),
    });
    let (stop, stopped) = oneshot::channel::<()>();
    let probe = listen_probe(0).unwrap();
    let task = tokio::spawn(async move {
        serve(listener, probe, cell, TESTS, async move {
            let _ = stopped.await;
        })
        .await
        .unwrap();
    });

    for address in ["127.0.0.1", "::1"] {
        let address = SocketAddr::new(address.parse().unwrap(), port);
        assert_eq!(
            call(address, "GET", "/info", b"").await.status,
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

/// Raport domeny sekretów wiąże najem, usługę strażnika, zestaw HPKE, klucz oferty i nonce
/// (FW-304); odpowiedź niesie klucz i czas jego życia, a `/info` stan strażnika bez powodu.
#[tokio::test]
async fn a_report_for_secrets_binds_the_offer_key() {
    let cell = Running::for_secrets().await;
    let _guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;

    let quote = call(cell.address, "POST", "/quote", &secrets_quote()).await;
    assert_eq!(
        quote.status,
        200,
        "{}",
        String::from_utf8_lossy(&quote.body)
    );
    let quote = quote.json();
    assert_eq!(
        keys(&quote),
        [
            "auxblob",
            "cert_chain",
            "expires_in",
            "hpke_key",
            "report",
            "tee_platform",
            "tls_bound"
        ]
    );
    let key: [u8; 32] = decode(&quote["hpke_key"]).try_into().unwrap();
    assert_eq!(quote["expires_in"], OFFER_LIFETIME.as_secs());
    assert_eq!(quote["tls_bound"], false);
    assert_eq!(
        decode(&quote["report"]),
        [
            b"DEV\0".as_slice(),
            &secrets_data(
                &lease(),
                &Service::parse(SERVICE).unwrap(),
                Suite::One,
                &key,
                &nonce()
            )
        ]
        .concat()
    );

    // Ten sam klucz, póki zostaje mu czas na pieczętowanie.
    let again = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    assert_eq!(decode(&again["hpke_key"]), key);

    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(
        info["guard"],
        json!({ "generation": 1, "stage": "awaiting_secrets" })
    );
    assert_eq!(readiness(&cell).await, "the guard holds no state key");

    cell.stop().await;
}

/// Pakiet dla klucza oferty idzie do strażnika z odbiorcą z jego stanu, a dowód trzymania klucza
/// wraca do nadawcy. Klucz oferty otwiera jeden pakiet; po kluczu stanu komórka jest gotowa.
#[tokio::test]
async fn a_package_goes_to_the_guard_and_its_proof_comes_back() {
    let cell = Running::for_secrets().await;
    let guard = link_guard(
        &cell,
        1,
        vec![
            ready(GuardStage::AwaitingSecrets),
            ready(GuardStage::Starting),
        ],
        |_| Some(Outcome::Accepted { held: [3; 32] }),
    )
    .await;

    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let key = decode(&quote["hpke_key"]);
    let answer = deliver(cell.address, &package(&key)).await;
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(
        answer.json(),
        json!({ "outcome": "accepted", "held": STANDARD.encode([3; 32]) })
    );

    let delivered = guard.taken.recv().unwrap();
    assert_eq!(**delivered.key, STATE_KEY);
    assert_eq!(
        (
            delivered.issued_at,
            delivered.min_height,
            delivered.hpke.to_vec()
        ),
        (1_766_300_000, 5, key.clone())
    );
    assert_eq!(
        (
            delivered.service.as_str(),
            delivered.config_hash,
            delivered.sender,
            delivered.epoch,
            &delivered.lease,
        ),
        (SERVICE, [4; 32], sender(), 1, &lease())
    );

    // Ten sam pakiet drugi raz: klucz oferty już go otworzył i zginął.
    let again = deliver(cell.address, &package(&key)).await;
    assert_eq!((again.status, again.text().as_str()), (422, "no_offer"));

    let mut state = cell.link.state();
    state
        .wait_for(|linked| {
            linked
                .as_ref()
                .and_then(|linked| linked.ready.as_ref())
                .is_some_and(|ready| ready.stage == GuardStage::Starting)
        })
        .await
        .unwrap();
    assert_eq!(readiness(&cell).await, "ok");

    cell.stop().await;
}

/// Prawdziwy strażnik (`aura_guard::life`) na końcu łącza komórki, z konfiguracją dla jej najmu.
struct RealGuard {
    addressee: aura_guard::life::Addressee,
    _directories: GuardDirectories,
}

impl RealGuard {
    /// Strażnik na łączu generacji `generation` komórki `cell`; jego życie biegnie w tle.
    fn start(cell: &Running, generation: u64) -> RealGuard {
        let directories = GuardDirectories::new();
        let mut variables = directories.variables();
        variables.push(("AURA_CELL_LEASE".to_owned(), lease().to_string()));
        let config = aura_guard::config::Config::read(&korea::envelope::Variables::from_pairs(
            variables
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        ))
        .unwrap();
        let (deliver, deliveries) = tokio::sync::mpsc::channel(1);
        let aura_guard::life::Started {
            life,
            stage,
            addressee,
            ..
        } = aura_guard::life::start(config, deliveries).unwrap();
        let serve_link =
            aura_cell::serve_link::ServeLink::new(addressee.clone(), stage, deliver).unwrap();
        let (serve_end, guard_end) = aura_cell::control::pair().unwrap();
        serve_link.relink(generation, guard_end).unwrap();
        tokio::spawn(Arc::clone(&serve_link).push());
        tokio::spawn(life);
        cell.link.relink(generation, serve_end).unwrap();
        RealGuard {
            addressee,
            _directories: directories,
        }
    }

    /// Pakiet z kluczem stanu [`STATE_KEY`] od nadawcy [`SENDER`] dla oferty `quote` z kluczem
    /// `key`, na żądanie z [`nonce`], dla tego strażnika.
    fn package(&self, quote: &Value, key: [u8; 32]) -> Vec<u8> {
        use aura_chain_sdk::cell::quote::{Isolation, LOCALNET_CHAIN_ID, Quote};
        use aura_chain_sdk::secrets::{
            self, Offer, STATE_KEY_SECRET, Secrets, SystemRandom, Terms,
        };

        let text = |name: &str| quote[name].as_str().unwrap().to_owned();
        let offer = Offer {
            quote: Quote {
                report: text("report"),
                cert_chain: text("cert_chain"),
                tee_platform: text("tee_platform"),
                auxblob: text("auxblob"),
                tls_bound: quote["tls_bound"].as_bool().unwrap(),
            },
            hpke_key: key,
        };
        let mut state_key = Secrets::new();
        state_key
            .insert(STATE_KEY_SECRET, Zeroizing::new(STATE_KEY.to_vec()))
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        secrets::seal_for_cell(
            &secrets::Cell {
                lease: &lease(),
                service: &Service::parse(SERVICE).unwrap(),
                isolation: Isolation::Tee,
                chain_id: LOCALNET_CHAIN_ID,
            },
            &aura_chain_sdk::binding::ManifestService::parse("echo").unwrap(),
            &serving_echo(&lease(), self.addressee.config),
            &nonce(),
            &offer,
            &Terms {
                epoch: self.addressee.epoch,
                issued_at: now,
                min_height: 1,
                config: self.addressee.config,
            },
            &state_key,
            &ed25519_consensus::SigningKey::from(SENDER_SEED),
            &mut SystemRandom,
        )
        .unwrap()
    }
}

/// M9 przeglądu planu S4: droga klucza stanu przez prawdziwe części. Nadawca pieczętuje pakiet
/// SDK dla raportu komórki, `serve` otwiera go kluczem HPKE oferty i podaje łączem strażnikowi
/// aury, który bierze klucz i odpowiada dowodem trzymania klucza; jego stan wraca do `/info`.
/// Powtórka pakietu nie przechodzi, a pakiet dla nowej oferty strażnik z kluczem odrzuca.
#[tokio::test(flavor = "multi_thread")]
async fn a_real_package_reaches_a_real_guard() {
    let cell = Running::start_opening(
        Reporter::Dev,
        Limits {
            pod_secrets: true,
            ..TESTS
        },
        Arc::new(aura_cell::secrets::CellOpener),
    )
    .await;
    let guard = RealGuard::start(&cell, 1);
    let mut state = cell.link.state();
    let stage = |stage: GuardStage| {
        move |linked: &Option<aura_cell::guard_link::Linked>| {
            linked
                .as_ref()
                .and_then(|linked| linked.ready.as_ref())
                .is_some_and(|ready| ready.stage == stage)
        }
    };
    state
        .wait_for(stage(GuardStage::AwaitingSecrets))
        .await
        .unwrap();

    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let key: [u8; 32] = decode(&quote["hpke_key"]).try_into().unwrap();
    let package = guard.package(&quote, key);
    let answer = deliver(cell.address, &package).await;
    assert_eq!(answer.status, 200, "{}", answer.text());
    let answered = answer.json();
    assert_eq!(answered["outcome"], "accepted");
    let held: [u8; 32] = decode(&answered["held"]).try_into().unwrap();
    assert!(aura_chain_sdk::secrets::verify_held(
        &STATE_KEY, &key, &held
    ));

    state.wait_for(stage(GuardStage::Starting)).await.unwrap();
    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(
        info["guard"],
        json!({ "generation": 1, "stage": "starting" })
    );

    let again = deliver(cell.address, &package).await;
    assert_eq!((again.status, again.text().as_str()), (422, "no_offer"));

    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let next: [u8; 32] = decode(&quote["hpke_key"]).try_into().unwrap();
    assert_ne!(next, key);
    let held = deliver(cell.address, &guard.package(&quote, next)).await;
    assert_eq!(held.status, 409, "{}", held.text());
    assert!(held.text().starts_with("key_held: "), "{}", held.text());

    cell.stop().await;
}

/// AF-Q282: klucz oferty żyje tyle co jeden proces strażnika. Pakiet na klucz generacji N nie
/// otwiera się po restarcie strażnika (generacja N+1), a raport N+1 ma inny klucz.
#[tokio::test]
async fn a_package_for_the_guard_before_a_restart_is_refused() {
    let cell = Running::for_secrets().await;
    let first = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;
    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let old = decode(&quote["hpke_key"]);

    // Strażnik pada: bez łącza nie ma raportu sekretów ani dostawy.
    drop(first.taken);
    let mut state = cell.link.state();
    let (serve_end, guard_end) = aura_cell::control::pair().unwrap();
    drop(guard_end);
    cell.link.relink(2, serve_end).unwrap();
    state.wait_for(Option::is_none).await.unwrap();
    first.thread.join().unwrap();
    let quote = call(cell.address, "POST", "/quote", &secrets_quote()).await;
    assert_eq!((quote.status, quote.text().as_str()), (503, "no guard"));
    let answer = deliver(cell.address, &package(&old)).await;
    assert_eq!((answer.status, answer.text().as_str()), (503, "no guard"));
    assert_eq!(readiness(&cell).await, "no guard");
    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(info["guard"], Value::Null);

    // Nowy proces strażnika: stary pakiet się nie otwiera, raport ma nowy klucz.
    let _second = link_guard(&cell, 3, vec![ready(GuardStage::AwaitingSecrets)], |_| {
        Some(Outcome::Accepted { held: [3; 32] })
    })
    .await;
    let answer = deliver(cell.address, &package(&old)).await;
    assert_eq!((answer.status, answer.text().as_str()), (422, "no_offer"));
    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let new = decode(&quote["hpke_key"]);
    assert_ne!(new, old);
    assert_eq!(
        deliver(cell.address, &package(&old)).await.text(),
        "decrypt"
    );
    assert_eq!(deliver(cell.address, &package(&new)).await.status, 200);

    cell.stop().await;
}

/// Odmowy strażnika przechodzą z kodem i tekstem: klucz już trzymany to 409, reszta 422.
#[tokio::test]
async fn the_refusals_of_the_guard_keep_their_names() {
    for (code, status, text) in [
        (RefusalCode::KeyHeld, 409, "key_held: refusing"),
        (RefusalCode::IssuedLater, 422, "issued_later: refusing"),
        (
            RefusalCode::NotForThisGuard,
            422,
            "not_for_this_guard: refusing",
        ),
    ] {
        let cell = Running::for_secrets().await;
        let _guard = link_guard(
            &cell,
            1,
            vec![ready(GuardStage::AwaitingSecrets)],
            move |_| {
                Some(Outcome::Refused {
                    code,
                    text: "refusing".to_owned(),
                })
            },
        )
        .await;
        let quote = call(cell.address, "POST", "/quote", &secrets_quote())
            .await
            .json();
        let answer = deliver(cell.address, &package(&decode(&quote["hpke_key"]))).await;
        assert_eq!((answer.status, answer.text().as_str()), (status, text));
        cell.stop().await;
    }
}

/// Strażnik, który bierze pakiet i milczy, daje wynik nieznany (503), a nadawca pyta o nowy raport.
#[tokio::test]
async fn a_silent_guard_leaves_the_outcome_unknown() {
    let cell = Running::for_secrets().await;
    let _guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;
    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let answer = deliver(cell.address, &package(&decode(&quote["hpke_key"]))).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (
            503,
            "the outcome is unknown; read /info and ask for a new report"
        )
    );

    cell.stop().await;
}

/// Wiązanie usługi na najem `lease`, usługę manifestu `echo` i skrót konfiguracji `config`, jak je
/// zapisuje łańcuch, bez dowodu (localnet), podpisane bieżącym kluczem tożsamości.
fn serving_echo(
    lease: &aura_chain_sdk::cell::lease::Lease,
    config: [u8; 32],
) -> aura_chain_sdk::binding::Serving {
    use buffa::Message as _;

    let entry = aura_chain_sdk::proto::aura::catalog::v1::Binding {
        lease: lease.to_string(),
        manifest_service: "echo".to_owned(),
        guard_config_hash: config.to_vec(),
        sequence: 1,
        mirrorboards_chain_id: "mirrorboards-localnet".to_owned(),
        key: vec![2; 33],
        ..Default::default()
    }
    .encode_to_vec();
    aura_chain_sdk::binding::unproven(1, &entry)
        .unwrap()
        .serving("mirrorboards-localnet", &[2; 33])
        .unwrap()
}

/// Gotowość (H1): każdy stan strażnika poza oczekiwaniem na klucz i poza wiązaniem usługi, które
/// wskazuje inny najem (FW-316), tylko strażnik tego najmu, na porcie sondy; `/info` podaje sam
/// stan.
#[tokio::test]
async fn the_cell_is_ready_once_its_guard_holds_a_state_key_and_serves_its_binding() {
    let cell = Running::for_secrets().await;
    for (generation, stage, answer) in [
        (
            1,
            GuardStage::AwaitingSecrets,
            "the guard holds no state key",
        ),
        (2, GuardStage::Starting, "ok"),
        (3, GuardStage::Serving, "ok"),
        (
            4,
            GuardStage::Unbound,
            "the binding of the service does not point to this guard",
        ),
        (5, GuardStage::Refusing, "ok"),
    ] {
        let _guard = link_guard(&cell, generation, vec![ready(stage)], |_| None).await;
        assert_eq!(readiness(&cell).await, answer, "{stage:?}");
        assert_eq!(
            call(cell.address, "GET", "/info", b"").await.json()["guard"],
            json!({ "generation": generation, "stage": stage.name() }),
            "{stage:?}"
        );
    }

    cell.stop().await;
}

/// Ten sam pakiet dwa razy naraz: klucz oferty otwiera go raz, więc strażnik dostaje jedną dostawę.
#[tokio::test]
async fn one_package_sent_twice_at_once_is_delivered_once() {
    let cell = Running::for_secrets().await;
    let guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| {
        Some(Outcome::Accepted { held: [3; 32] })
    })
    .await;
    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let sealed = package(&decode(&quote["hpke_key"]));
    let (one, two) = tokio::join!(
        deliver(cell.address, &sealed),
        deliver(cell.address, &sealed)
    );
    let mut answers = [
        (one.status, one.body.clone()),
        (two.status, two.body.clone()),
    ];
    answers.sort();
    assert_eq!(answers[0].0, 200);
    assert_eq!(answers[1], (422, b"no_offer".to_vec()));
    guard.taken.recv().unwrap();
    assert!(guard.taken.try_recv().is_err(), "one delivery");

    cell.stop().await;
}

/// Restart strażnika w trakcie dostawy: wynik nieznany od razu, klucz oferty zużyty, a nowy
/// strażnik dostawy nie dostaje.
#[tokio::test]
async fn a_guard_restart_during_a_delivery_leaves_the_outcome_unknown() {
    let cell = Running::for_secrets().await;
    let (taken, take) = std::sync::mpsc::channel();
    let first = link_guard(
        &cell,
        1,
        vec![ready(GuardStage::AwaitingSecrets)],
        move |_| {
            taken.send(()).unwrap();
            None
        },
    )
    .await;
    let quote = call(cell.address, "POST", "/quote", &secrets_quote())
        .await
        .json();
    let sealed = package(&decode(&quote["hpke_key"]));
    let delivering = {
        let address = cell.address;
        let sealed = sealed.clone();
        tokio::spawn(async move { deliver(address, &sealed).await })
    };
    tokio::task::spawn_blocking(move || take.recv().unwrap())
        .await
        .unwrap();

    let started = std::time::Instant::now();
    let second = link_guard(&cell, 2, vec![ready(GuardStage::AwaitingSecrets)], |_| {
        Some(Outcome::Accepted { held: [3; 32] })
    })
    .await;
    let answer = delivering.await.unwrap();
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (
            503,
            "the outcome is unknown; read /info and ask for a new report"
        )
    );
    assert!(
        started.elapsed() < aura_cell::guard_link::ANSWER_TIMEOUT,
        "{:?}",
        started.elapsed()
    );
    let again = deliver(cell.address, &sealed).await;
    assert_eq!((again.status, again.text().as_str()), (422, "no_offer"));
    assert!(
        second.taken.try_recv().is_err(),
        "nothing for the new guard"
    );
    drop(first);

    cell.stop().await;
}

/// Bez stanu strażnika albo ze strażnikiem innego najmu komórka nie daje raportu sekretów ani nie
/// przyjmuje pakietu.
#[tokio::test]
async fn a_guard_without_a_state_or_of_another_lease_takes_no_secrets() {
    let cell = Running::for_secrets().await;
    let _silent = link_guard(&cell, 1, Vec::new(), |_| None).await;
    for (path, body) in [("/quote", secrets_quote()), ("/secrets", package(&[1; 32]))] {
        let answer = if path == "/secrets" {
            deliver(cell.address, &body).await
        } else {
            call(cell.address, "POST", path, &body).await
        };
        assert_eq!(
            (answer.status, answer.text().as_str()),
            (503, "the guard has not told its state"),
            "{path}"
        );
    }
    assert_eq!(readiness(&cell).await, "the guard has not told its state");
    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(info["guard"], json!({ "generation": 1, "stage": null }));

    let other = Ready {
        lease: lease_at(2),
        ..ready(GuardStage::Serving)
    };
    let _other = link_guard(&cell, 2, vec![other], |_| None).await;
    let answer = call(cell.address, "POST", "/quote", &secrets_quote()).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (503, "the guard is of another lease")
    );
    assert_eq!(readiness(&cell).await, "the guard is of another lease");

    cell.stop().await;
}

/// Pakiet ma jeden typ i granicę rozmiaru, a jego bajty nie trafiają do odpowiedzi.
#[tokio::test]
async fn a_package_has_one_type_and_a_size_limit() {
    let cell = Running::for_secrets().await;
    let _guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;

    for content_type in [None, Some("application/json")] {
        let answer = call_typed(
            TcpStream::connect(cell.address).await.unwrap(),
            "POST",
            "/secrets",
            content_type,
            &package(&[1; 32]),
        )
        .await;
        assert_eq!(
            (answer.status, answer.text().as_str()),
            (415, "a package is application/octet-stream"),
            "{content_type:?}"
        );
    }
    let answer = deliver(cell.address, &vec![0x5e; 4097]).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (413, "the package is larger than 4096 bytes")
    );
    let answer = deliver(cell.address, &[0x5e; 79]).await;
    assert_eq!((answer.status, answer.text().as_str()), (422, "no_offer"));
    call(cell.address, "POST", "/quote", &secrets_quote()).await;
    let answer = deliver(cell.address, &[0x5e; 79]).await;
    assert_eq!((answer.status, answer.text().as_str()), (422, "format"));

    cell.stop().await;
}

/// Domena sekretów ma własny limit tempa: raporty bez sekretów go nie wyczerpią.
#[tokio::test]
async fn the_secrets_domain_has_its_own_rate() {
    let cell = Running::start_with(
        Reporter::Dev,
        Limits {
            reports_per_second: 1,
            report_burst: 1,
            pod_secrets: true,
            ..TESTS
        },
    )
    .await;
    let _guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;

    assert_eq!(
        call(cell.address, "POST", "/quote", &quote_body(None))
            .await
            .status,
        200
    );
    assert_eq!(
        call(cell.address, "POST", "/quote", &quote_body(None))
            .await
            .status,
        429
    );
    assert_eq!(
        call(cell.address, "POST", "/quote", &secrets_quote())
            .await
            .status,
        200
    );
    let answer = deliver(cell.address, &package(&[1; 32])).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (429, "too many deliveries")
    );

    cell.stop().await;
}

/// Jedno źródło (sam pod) trzyma najwyżej 16 połączeń; kolejne komórka zamyka od razu, a inne
/// źródła mają swoje miejsca.
#[tokio::test]
async fn one_source_holds_at_most_its_share_of_connections() {
    let cell = Running::start(Reporter::Dev).await;

    let _silent = silent_connections(cell.address, 16).await;
    // Kolejność accept: połączenie ponad udział zamyka komórka, zanim przeczyta z niego bajt.
    let mut over = TcpStream::connect(cell.address).await.unwrap();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), over.read(&mut byte))
        .await
        .expect("the cell closes a connection over the share");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    cell.stop().await;
}

/// Nadzorca komórki z dwojgiem dzieci jako proces.
mod supervised {
    use super::*;

    use rustix::process::{Pid, Signal};

    /// Najdłuższe czekanie na wiersz nadzorcy albo koniec jego stderr: kończy tylko test, który
    /// zawisł; zwykle przychodzą po milisekundach.
    const HUNG: Duration = Duration::from_secs(30);

    /// Najdłuższe czekanie na `ok` sondy startu komórki: wspólne na wszystkie próby.
    const HEALTHY: Duration = Duration::from_secs(30);

    /// Nadzorca zaraz po starcie: proces, dziennik, porty z wiersza `holding the ports` (kanał
    /// zamyka się z końcem stderr) i wątek, który czyta stderr.
    struct Spawned {
        process: std::process::Child,
        _guard: GuardDirectories,
        log: Arc<Mutex<String>>,
        holding: std::sync::mpsc::Receiver<Option<(u16, u16, u16)>>,
        reader: std::thread::JoinHandle<()>,
    }

    /// Nadzorca komórki (`aura-cell` bez argumentów) jako proces, na portach od systemu,
    /// z dziennikiem z jego stderr i stderr jego dzieci.
    struct Supervised {
        process: std::process::Child,
        _guard: GuardDirectories,
        port: u16,
        guard_port: u16,
        probe_port: u16,
        log: Arc<Mutex<String>>,
    }

    /// Wartość pola `name=` w wierszu dziennika.
    fn field<T: std::str::FromStr>(line: &str, name: &str) -> Option<T> {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))?
            .trim_matches('"')
            .parse()
            .ok()
    }

    impl Supervised {
        /// Nadzorca komórki dev najmu `lease`.
        fn start(lease: &str) -> Supervised {
            Supervised::with(&[("AURA_CELL_DEV", "1"), ("AURA_CELL_LEASE", lease)])
        }

        /// Nadzorca komórki z raportami configfs-tsm: tu go nie ma, więc każde `serve` pada zaraz
        /// po starcie, a nadzorca (który configfs nie otwiera) trzyma porty.
        fn failing() -> Supervised {
            Supervised::with(&[("AURA_CELL_LEASE", &lease().to_string())])
        }

        /// `AURA_CELL_PORT=0`, `AURA_CELL_GUARD_PORT=0` i `AURA_CELL_PROBE_PORT=0`: porty daje system
        /// nadzorcy, który je wiąże
        /// i zgłasza w wierszu `holding the ports`; test nigdy nie trzyma numeru portu, którego
        /// nikt nie związał.
        fn with(environment: &[(&str, &str)]) -> Supervised {
            let Spawned {
                mut process,
                _guard,
                log,
                holding,
                ..
            } = Supervised::spawn(environment);
            // Nadzorca, który kończy się przed tym wierszem, zamyka stderr, a z nim kanał.
            let (port, guard_port, probe_port) = match holding.recv_timeout(HUNG) {
                Ok(Some(ports)) => ports,
                outcome => {
                    stop(&mut process);
                    panic!(
                        "the supervisor did not hold the ports ({outcome:?}):\n{}",
                        log.lock().unwrap()
                    )
                }
            };

            Supervised {
                process,
                _guard,
                port,
                guard_port,
                probe_port,
                log,
            }
        }

        /// Nadzorca na portach od systemu z wątkiem, który czyta jego stderr do dziennika i podaje
        /// porty z wiersza `holding the ports`. Strażnik ma pełną konfigurację z katalogami
        /// tego nadzorcy; `environment` ją uzupełnia albo nadpisuje, także porty.
        fn spawn(environment: &[(&str, &str)]) -> Spawned {
            let guard = GuardDirectories::new();
            let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
                .env_clear()
                .envs(guard.variables())
                .env("AURA_CELL_PORT", "0")
                .env("AURA_CELL_GUARD_PORT", "0")
                .env("AURA_CELL_PROBE_PORT", "0")
                // Testy pytają port sondy z pętli zwrotnej, czyli z samego poda.
                .env("AURA_CELL_POD_PROBES", "1")
                .envs(environment.iter().copied())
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
                    if line.contains("holding the ports") {
                        let ports = (
                            field(&line, "port"),
                            field(&line, "guard_port"),
                            field(&line, "probe_port"),
                        );
                        let _ = held.send(match ports {
                            (Some(port), Some(guard), Some(probe)) => Some((port, guard, probe)),
                            _ => None,
                        });
                    }
                    let mut log = written.lock().unwrap();
                    log.push_str(&line);
                    log.push('\n');
                }
            });

            Spawned {
                process,
                _guard: guard,
                log,
                holding,
                reader,
            }
        }

        fn address(&self) -> SocketAddr {
            SocketAddr::from(([127, 0, 0, 1], self.port))
        }

        fn probe(&self) -> SocketAddr {
            SocketAddr::from(([127, 0, 0, 1], self.probe_port))
        }

        fn log(&self) -> String {
            self.log.lock().unwrap().clone()
        }

        /// Dzieci `role`, które nadzorca uruchomił, po kolei.
        fn children(&self, role: &str) -> Vec<i32> {
            self.log()
                .lines()
                .filter(|line| {
                    line.contains("child started")
                        && field::<String>(line, "role").as_deref() == Some(role)
                })
                .filter_map(|line| field(line, "pid"))
                .collect()
        }

        /// Czeka, aż w dzienniku będzie `count` wierszy z `text`.
        async fn wait_lines(&self, text: &str, count: usize) {
            for _ in 0..1000 {
                if self.log().matches(text).count() >= count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not {count} lines of {text:?}:\n{}", self.log());
        }

        /// Czeka, aż będzie `count` dzieci `role`.
        async fn wait_children(&self, role: &str, count: usize) {
            for _ in 0..1000 {
                if self.children(role).len() >= count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!(
                "{} children {role}, not {count}:\n{}",
                self.children(role).len(),
                self.log()
            );
        }

        /// Czeka, aż `serve` odpowie 200 `ok` na sondę startu, najwyżej [`HEALTHY`] na całość.
        async fn healthy(&self) {
            let until = tokio::time::Instant::now() + HEALTHY;
            let mut last = String::from("no attempt");
            while tokio::time::Instant::now() < until {
                let request = format!("GET {STARTED_PATH} HTTP/1.1\r\nHost: cell\r\n\r\n");
                let answer = tokio::time::timeout_at(until, async {
                    let mut stream = TcpStream::connect(self.probe())
                        .await
                        .map_err(|error| format!("connect: {}", error.kind()))?;
                    stream
                        .write_all(request.as_bytes())
                        .await
                        .map_err(|error| format!("request: {}", error.kind()))?;
                    let mut answer = Vec::new();
                    stream
                        .read_to_end(&mut answer)
                        .await
                        .map_err(|error| format!("answer: {}", error.kind()))?;
                    Ok::<_, String>(String::from_utf8_lossy(&answer).into_owned())
                })
                .await;
                match answer {
                    Ok(Ok(answer)) if answer.starts_with("HTTP/1.1 200 ") => {
                        assert!(answer.ends_with("\r\n\r\nok"), "{answer:?}");
                        return;
                    }
                    Ok(Ok(answer)) => last = format!("{answer:?}"),
                    Ok(Err(error)) => last = error,
                    Err(_) => last = "no answer before the deadline".to_owned(),
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!(
                "the probe port {} of the cell did not answer ok within {HEALTHY:?} \
                 (last: {last}):\n{}",
                self.probe_port,
                self.log()
            );
        }

        fn signal(&self, pid: i32, signal: Signal) {
            rustix::process::kill_process(Pid::from_raw(pid).unwrap(), signal).unwrap();
        }
    }

    impl Drop for Supervised {
        fn drop(&mut self) {
            stop(&mut self.process);
        }
    }

    fn alive(pid: i32) -> bool {
        rustix::process::test_kill_process(Pid::from_raw(pid).unwrap()).is_ok()
    }

    /// Zatrzymuje nadzorcę `process`: SIGTERM, żeby zakończył też dzieci (SIGKILL zostawiłby je
    /// sierotami z portami i z końcem stderr nadzorcy), a SIGKILL dopiero po czasie nadzorcy na
    /// zatrzymanie obojga.
    fn stop(process: &mut std::process::Child) {
        if let Ok(Some(_)) = process.try_wait() {
            return;
        }
        let pid = Pid::from_raw(process.id() as i32).unwrap();
        let _ = rustix::process::kill_process(pid, Signal::TERM);
        let deadline = std::time::Instant::now()
            + aura_cell::supervisor::STOP_TIMEOUT * 2
            + Duration::from_secs(2);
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

    const FAMILIES: [(Option<bool>, bool); 5] = [
        (None, false),
        (Some(true), false),
        (Some(false), false),
        (None, true),
        (Some(false), true),
    ];

    /// Po awarii `serve` porty zostają przy nadzorcy przez całą przerwę: nikt obok (IPv4, IPv6
    /// osobno i dual-stack, także z `SO_REUSEPORT` tego samego użytkownika) ich nie zwiąże, także
    /// portu sondy (dual-stack jak port komórki).
    /// Połączenie z przerwy czeka w kolejce gniazda i obsługuje je nowe `serve`. Strażnika restart
    /// nie rusza: ten sam proces dostaje nowe łącze. SIGTERM kończy nadzorcę i oboje dzieci.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_ports_stay_with_the_supervisor_while_a_child_comes_back() {
        let mut cell = Supervised::start(&lease().to_string());
        cell.healthy().await;
        cell.wait_children("serve", 1).await;
        cell.wait_children("guard", 1).await;
        let first = cell.children("serve")[0];
        let guard = cell.children("guard")[0];

        cell.signal(first, Signal::KILL);
        let mut waiting = None;
        let mut checks = 0;
        while cell.children("serve").len() < 2 {
            for port in [cell.port, cell.guard_port, cell.probe_port] {
                for (v6, reuse_port) in FAMILIES {
                    assert!(
                        taken(port, v6, reuse_port),
                        "the port {port} is free in the break (v6 {v6:?}, reuse_port {reuse_port})"
                    );
                }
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
                "/info",
                b"",
            ),
        )
        .await
        .expect("an answer to the connection made in the break");
        assert_eq!(answer.status, 200, "the connection made in the break");

        // Strażnik ten sam, z łączem nowej generacji.
        cell.wait_lines("a new link generation=2", 1).await;
        assert_eq!(cell.children("guard"), [guard], "{}", cell.log());
        assert!(alive(guard));

        // Nadzorca przekazuje SIGTERM dzieciom, więc kończą się od razu, a nie po czasie nadzorcy
        // na zatrzymanie (10 s) i SIGKILL.
        let second = cell.children("serve")[1];
        cell.signal(cell.process.id() as i32, Signal::TERM);
        let mut status = None;
        for _ in 0..300 {
            status = cell.process.try_wait().unwrap();
            if status.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status =
            status.unwrap_or_else(|| panic!("the supervisor did not stop in 3 s:\n{}", cell.log()));
        assert!(status.success(), "{status:?}\n{}", cell.log());
        assert!(!cell.log().contains("did not stop"), "{}", cell.log());
        for child in [second, guard] {
            assert!(!alive(child), "a child outlived its supervisor");
        }
    }

    /// Strażnik, który padnie, wraca sam, `serve` zostaje ten sam z łączem nowej generacji,
    /// a port strażnika jest przez cały czas przy nadzorcy.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_guard_comes_back_and_serve_stays() {
        let cell = Supervised::start(&lease().to_string());
        cell.healthy().await;
        cell.wait_children("guard", 1).await;
        let serve = cell.children("serve")[0];
        let guard = cell.children("guard")[0];

        cell.signal(guard, Signal::KILL);
        while cell.children("guard").len() < 2 {
            for (v6, reuse_port) in FAMILIES {
                assert!(taken(cell.guard_port, v6, reuse_port));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cell.wait_lines("a new link generation=2", 1).await;
        assert_eq!(cell.children("serve"), [serve], "{}", cell.log());
        cell.healthy().await;
    }

    /// `serve`, które pada od razu (tu: brak configfs-tsm), wraca coraz rzadziej: w 2 s najwyżej
    /// kilka startów, a nie pętla; strażnik startuje raz.
    #[tokio::test]
    async fn a_child_that_fails_at_once_comes_back_ever_slower() {
        let cell = Supervised::failing();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let starts = cell.children("serve").len();
        assert!(
            (3..=6).contains(&starts),
            "{starts} starts in 2 s:\n{}",
            cell.log()
        );
        assert_eq!(cell.children("guard").len(), 1, "{}", cell.log());
    }

    /// Nadzorca ze złą konfiguracją kończy się błędem bez dziecka. Porty wiąże wcześniej (pierwszy
    /// krok, przed czymkolwiek wolnym), a z jego końcem porty wracają.
    #[test]
    fn a_supervisor_of_a_bad_configuration_ends_without_a_child() {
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
            (
                "an address of the guard from its operator",
                vec![
                    ("AURA_CELL_DEV", "1"),
                    ("AURA_CELL_LEASE", "LEASE"),
                    ("KOREA_SERVER_LISTEN", "[::]:1"),
                ],
            ),
            (
                "a variable the guard does not know",
                vec![
                    ("AURA_CELL_DEV", "1"),
                    ("AURA_CELL_LEASE", "LEASE"),
                    ("AURA_GUARD_UNKNOWN", "1"),
                ],
            ),
            (
                "a bad permission of probes from the pod",
                vec![
                    ("AURA_CELL_DEV", "1"),
                    ("AURA_CELL_LEASE", "LEASE"),
                    ("AURA_CELL_POD_PROBES", "yes"),
                ],
            ),
            (
                "a sender of small order",
                vec![
                    ("AURA_CELL_DEV", "1"),
                    ("AURA_CELL_LEASE", "LEASE"),
                    (
                        "AURA_GUARD_SENDER",
                        "0100000000000000000000000000000000000000000000000000000000000000",
                    ),
                ],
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
                ..
            } = Supervised::spawn(&environment);
            // Porty idą pierwsze: wiersz `holding the ports`, potem koniec stderr zamyka kanał.
            let held = holding.recv_timeout(HUNG);
            let ended = holding.recv_timeout(HUNG);
            if ended != Err(std::sync::mpsc::RecvTimeoutError::Disconnected) {
                stop(&mut process);
            }
            let status = process.wait().unwrap();
            reader.join().unwrap();
            let log = log.lock().unwrap().clone();
            assert!(
                matches!(held, Ok(Some(_))),
                "{what}: it did not hold the ports first\n{log}"
            );
            assert_eq!(
                ended,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
                "{what}: it did not end\n{log}"
            );
            assert!(!status.success(), "{what}: {status:?}\n{log}");
            assert!(
                !log.contains("child started"),
                "{what}: a child started\n{log}"
            );
        }
    }

    /// Nadzorca, któremu ktoś w podzie zajął port komórki, strażnika albo sondy, kończy się błędem, który
    /// to mówi, bez wiersza `holding the ports` i bez dziecka: port, który trzyma aura-cell, jest
    /// jej przez całe życie procesu, więc dostawca, który pyta o raport tylko komórkę po sondzie
    /// startu na tym porcie, nie trafi w cudzy serwer.
    #[test]
    fn a_supervisor_whose_port_the_tenant_took_ends() {
        // Najemca na `[::]` tylko IPv6 i na `0.0.0.0`: komórka słucha w obu rodzinach naraz.
        for (variable, v6) in [
            ("AURA_CELL_PORT", true),
            ("AURA_CELL_PORT", false),
            ("AURA_CELL_GUARD_PORT", true),
            ("AURA_CELL_GUARD_PORT", false),
            ("AURA_CELL_PROBE_PORT", true),
            ("AURA_CELL_PROBE_PORT", false),
        ] {
            let (domain, address) = if v6 {
                (
                    socket2::Domain::IPV6,
                    std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
                )
            } else {
                (
                    socket2::Domain::IPV4,
                    std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
                )
            };
            let tenant = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
            if v6 {
                tenant.set_only_v6(true).unwrap();
            }
            tenant.set_reuse_address(true).unwrap();
            tenant.bind(&address.into()).unwrap();
            tenant.listen(8).unwrap();
            let port = tenant
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
                .port()
                .to_string();
            let what = format!("{variable} (IPv6 {v6})");

            let lease = lease().to_string();
            let Spawned {
                mut process,
                log,
                holding,
                reader,
                ..
            } = Supervised::spawn(&[
                ("AURA_CELL_DEV", "1"),
                ("AURA_CELL_LEASE", &lease),
                (variable, &port),
            ]);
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
                "{what}: it held the ports or did not end\n{log}"
            );
            assert!(!status.success(), "{what}: {status:?}\n{log}");
            assert!(
                log.to_lowercase().contains("address already in use")
                    || log.to_lowercase().contains("addrinuse"),
                "{what}: no word of the port in use\n{log}"
            );
            assert!(
                !log.contains("child started"),
                "{what}: a child started\n{log}"
            );
        }
    }

    /// `serve` z `AURA_CELL_PORT=0` albo `AURA_CELL_PROBE_PORT=0` odmawia: port od systemu zna
    /// tylko nadzorca, który podaje dzieciom port związany.
    #[test]
    fn serve_refuses_the_port_of_the_system() {
        for variable in ["AURA_CELL_PORT", "AURA_CELL_PROBE_PORT"] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
                .arg("serve")
                .env_clear()
                .env("AURA_CELL_DEV", "1")
                .env("AURA_CELL_LEASE", lease().to_string())
                .env(variable, "0")
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(
                    "AURA_CELL_PORT or AURA_CELL_PROBE_PORT is 0: a child gets the bound port from its supervisor"
                ),
                "{variable}: {stderr}"
            );
        }
    }

    /// `serve` nie wiąże portu samo: bez gniazda sterującego z nasłuchującym gniazdem TCP na swoim
    /// porcie się nie uruchamia.
    #[test]
    fn serve_without_the_sockets_of_its_supervisor_does_not_start() {
        use aura_cell::control::{self, Control};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_port = probe.local_addr().unwrap().port();
        let file = tempfile::tempfile().unwrap();

        // Gniazdo sterujące z poprawnym startem, ale z listenerem na innym porcie.
        let (supervisor, child) = control::pair().unwrap();
        control::send(
            &supervisor,
            Control::Start {
                generation: 1,
                listeners: vec![other.into(), probe.into()],
                link: control::pair().unwrap().0,
            },
        )
        .unwrap();
        // Gniazdo sterujące bez wiadomości: nadzorca zamknął swój koniec.
        let (closed, silent) = control::pair().unwrap();
        drop(closed);

        for (what, stdin) in [
            ("no socket", std::process::Stdio::null()),
            ("a file", std::process::Stdio::from(file)),
            (
                "the listener itself",
                std::process::Stdio::from(std::os::fd::OwnedFd::from(listener)),
            ),
            (
                "a listener on another port",
                std::process::Stdio::from(child),
            ),
            ("no start", std::process::Stdio::from(silent)),
        ] {
            let mut serve = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
                .arg("serve")
                .env_clear()
                .env("AURA_CELL_DEV", "1")
                .env("AURA_CELL_LEASE", lease().to_string())
                .env("AURA_CELL_PORT", port.to_string())
                .env("AURA_CELL_PROBE_PORT", probe_port.to_string())
                .stdin(stdin)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            // `serve`, które przyjęło złe gniazdo, nie kończy się samo: po 5 s to porażka.
            let mut status = None;
            for _ in 0..500 {
                status = serve.try_wait().unwrap();
                if status.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if status.is_none() {
                serve.kill().unwrap();
                serve.wait().unwrap();
            }
            assert!(
                status.is_some_and(|status| !status.success()),
                "{what}: serve started"
            );
        }
        drop(supervisor);
    }

    /// Port sondy odpowiada dopiero `serve`, które zbudowało swój serwer TLS: port trzymany przez
    /// nadzorcę, gdy `serve` pada przed serwerem TLS (tu bez configfs), przyjmuje połączenie do
    /// kolejki, ale milczy, więc sonda kubeleta kończy się swoim limitem, a nie sukcesem.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_probe_port_without_serve_is_silent() {
        let failing = Supervised::failing();
        failing.wait_children("serve", 1).await;
        let mut stream = TcpStream::connect(failing.probe()).await.unwrap();
        stream
            .write_all(format!("GET {STARTED_PATH} HTTP/1.1\r\nHost: cell\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = Vec::new();
        let silent =
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut answer)).await;
        assert!(silent.is_err(), "{silent:?} {answer:?}\n{}", failing.log());
        assert!(answer.is_empty());
    }

    /// Oboje dzieci padają pierwsze przy braku pamięci, nie dają się zrzucić ani podejrzeć
    /// (`/proc/<pid>/environ` nieczytelne dla innych procesów tego użytkownika), a sonda startu
    /// przechodzi. Sonda gotowości czeka na klucz stanu strażnika, którego bez dostawy nie ma.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_children_go_first_when_memory_runs_out_and_the_start_probe_passes() {
        let cell = Supervised::with(&[
            ("AURA_CELL_DEV", "1"),
            ("AURA_CELL_LEASE", &lease().to_string()),
            ("AURA_GUARD_EPOCH", "7"),
        ]);
        cell.healthy().await;
        cell.wait_children("guard", 1).await;
        for child in [cell.children("serve")[0], cell.children("guard")[0]] {
            let adj = std::fs::read_to_string(format!("/proc/{child}/oom_score_adj")).unwrap();
            assert_eq!(adj.trim(), "1000");
            // Root czyta mimo to: wtedy sprawdza się chociaż, że `serve` nie dostało kopert
            // strażnika.
            if !rustix::process::geteuid().is_root() {
                let environ = std::fs::read(format!("/proc/{child}/environ"));
                assert!(
                    environ
                        .as_ref()
                        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied),
                    "the environment of {child} is readable: {environ:?}"
                );
            }
        }
        if rustix::process::geteuid().is_root() {
            let serve = cell.children("serve")[0];
            let environ = std::fs::read(format!("/proc/{serve}/environ")).unwrap();
            assert!(!environ.windows(11).any(|window| window == b"AURA_GUARD_"));
            // L-2 przeglądu kodu S4: gniazdo sterujące nie zostaje na stdin dziecka.
            for child in [serve, cell.children("guard")[0]] {
                let stdin = std::fs::read_link(format!("/proc/{child}/fd/0")).unwrap();
                assert_eq!(stdin, Path::new("/dev/null"), "{child}");
            }
        }

        assert_eq!(
            ask(cell.probe(), STARTED_PATH).await,
            (Some(200), "ok".to_owned())
        );
        // Strażnik mógł jeszcze nie podać stanu: pyta się do oczekiwanego zdania, najwyżej
        // HEALTHY.
        let expected = (
            Some(503),
            "the cell is not ready: the guard holds no state key".to_owned(),
        );
        let until = tokio::time::Instant::now() + HEALTHY;
        loop {
            let answer = ask(cell.probe(), READY_PATH).await;
            if answer == expected {
                break;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "the readiness did not become {expected:?} within {HEALTHY:?} (last: {answer:?})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// SPKI z odpowiedzi jako klucz P-384 o stałej długości.
fn spki_of(spki: &[u8]) -> [u8; SPKI_BYTES] {
    spki.try_into().expect("an SPKI of a P-384 key")
}
