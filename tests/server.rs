//! Komórka przez prawdziwy TLS, z klientem jak weryfikator dzwoniącego: przypina klucz serwera
//! (SPKI z uzgodnienia TLS, którego podpis sprawdza), a ważności, wystawcy i nazwy certyfikatu nie
//! sprawdza; zaufanie niesie raport, który wiąże ten klucz z nonce. Domenę sekretów sprawdza
//! z atrapą strażnika na drugim końcu łącza i atrapą klucza oferty. Tylko Linux: serwer komórki
//! i łącze ze strażnikiem (`SOCK_SEQPACKET`) są tylko na Linuksie.

#![cfg(target_os = "linux")]

mod common;

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::os::fd::OwnedFd;

use aura_cell::binding::Binding;
use aura_cell::connector::Connector;
use aura_cell::guard_link::GuardLink;
use aura_cell::inbox::Inbox;
use aura_cell::link::{
    self, Deliver, GuardStage, MAX_FRAME, Outcome, Ready, RefusalCode, ToGuard, ToServe,
};
use aura_cell::network::{Network, Place, Targets};
use aura_cell::report::{Configfs, Reporter, Tsm};
use aura_cell::secrets::{
    OFFER_LIFETIME, OfferKey, OpenRefusal, Opened, Opener, Package, Recipient,
};
use aura_cell::server::{
    CONNECTED_PATH, Cell, GUARDED_PATH, Limits, MAX_PROBES_PER_SOURCE, NOT_CONNECTED, NOT_GUARDED,
    NOT_READY, PROBE_CONNECTION, PROBE_OK, READY_PATH, STARTED_PATH, listen, listen_probe, serve,
};
use aura_cell::source::PodAddresses;
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::{SPKI_BYTES, Service, nonce_data, secrets_data, tls_data};
use aura_chain_sdk::secrets::MOST_PACKAGE_BYTES;
use aura_chain_sdk::sender_key::SenderKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use common::SERVICE;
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

/// Sieć poda, którą polityka już zamknęła.
async fn closed_network() -> Network {
    let network = Network::default();
    network.follow(targets(no_answer())).await;
    network
}

/// Adres, pod którym nikt nie słucha.
fn no_answer() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// Trzy adresy sprawdzenia polityki, z których odpowiada najwyżej kubelet `kubelet`.
fn targets(kubelet: SocketAddr) -> Targets {
    [
        (Place::NameServer, no_answer()),
        (Place::ClusterApi, no_answer()),
        (Place::Kubelet, kubelet),
    ]
}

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
    /// Koniec bieżącego łącza w `serve`, żeby test mógł je skończyć ([`Running::follow`]).
    following: tokio::sync::Mutex<Option<(OwnedFd, std::thread::JoinHandle<()>)>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

/// Atrapa klucza oferty: pakiet to `klucz publiczny ‖ klucz stanu ‖ u64be czas ‖ u64be
/// wysokość`, a za nimi ewentualny sekret łącznika; otwiera się tylko dla swojego klucza i odbiorcy
/// z usługą [`SERVICE`].
#[derive(Debug)]
struct FakeKey([u8; 32]);

impl OfferKey for FakeKey {
    fn public(&self) -> [u8; 32] {
        self.0
    }

    fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal> {
        let (package, connector) = package
            .split_first_chunk::<80>()
            .ok_or(OpenRefusal::Kept(Package::Format))?;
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
            checkpoint: aura_chain_sdk::checkpoint::Delivered {
                height: 70,
                hash: [7; 32],
                operator_signature: None,
            },
            issued_at: u64::from_be_bytes(package[64..72].try_into().unwrap()),
            min_height: u64::from_be_bytes(package[72..80].try_into().unwrap()),
            connector: (!connector.is_empty()).then(|| Zeroizing::new(connector.to_vec())),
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

/// Ziarno klucza podpisu nadawcy [`common::SENDER`].
const SENDER_SEED: [u8; 32] = [9; 32];

/// Klucz nadawcy w testach: [`common::SENDER`].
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

    /// Pełna konfiguracja strażnika poza najmem: koperta [`common::guard_variables`] i usługa
    /// manifestu, którą podaje provider.
    fn variables(&self) -> Vec<(String, String)> {
        let mut variables =
            common::guard_variables(self.state.path(), &self.tokens.path().join("token"));
        variables.push(("AURA_CELL_MANIFEST_SERVICE".to_owned(), "echo".to_owned()));
        variables.push(("AURA_CELL_GUARD_MEMORY".to_owned(), "67108864".to_owned()));
        variables
    }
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
    cell.follow(generation, serve_end).await;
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
        let recipient = Recipient::told(&ready(GuardStage::AwaitingSecrets));
        Running::start_for(recipient, reporter, limits, opener, None).await
    }

    /// Komórka testu, której strażnik to `recipient`, z łącznikiem `connector` albo bez.
    async fn start_for(
        recipient: Recipient,
        reporter: Reporter,
        limits: Limits,
        opener: Arc<dyn Opener>,
        connector: Option<Arc<Connector>>,
    ) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let probe = listen_probe(0).unwrap();
        let probe_address = SocketAddr::from(([127, 0, 0, 1], probe.local_addr().unwrap().port()));
        let link = Arc::new(GuardLink::default());
        let inbox = Arc::new(Inbox::new(recipient, Arc::clone(&link), opener));
        tokio::spawn(Arc::clone(&inbox).follow());
        let cell = Arc::new(Cell {
            reporter,
            binding: Binding::generate().unwrap(),
            inbox,
            connector,
            network: closed_network().await,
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
            following: tokio::sync::Mutex::new(None),
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// Prowadzi łącze `end` generacji `generation` w swoim wątku, jak `serve`; poprzednie najpierw
    /// kończy, bo `serve` ma jedno naraz.
    async fn follow(&self, generation: u64, end: OwnedFd) {
        self.unlink().await;
        let kept = end.try_clone().unwrap();
        let link = Arc::clone(&self.link);
        let thread = std::thread::spawn(move || link.follow(generation, end));
        *self.following.lock().await = Some((kept, thread));
        let mut state = self.link.state();
        state.wait_for(Option::is_some).await.unwrap();
    }

    /// Kończy bieżące łącze i czeka, aż `serve` to zobaczy.
    async fn unlink(&self) {
        if let Some((end, thread)) = self.following.lock().await.take() {
            let _ = rustix::net::shutdown(&end, rustix::net::Shutdown::Both);
            tokio::task::spawn_blocking(move || thread.join().unwrap())
                .await
                .unwrap();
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
            "connector",
            "guard",
            "protocol_version",
            "tee_platform",
            "tls_public_key"
        ]
    );
    assert_eq!(info_json["guard"], Value::Null, "no guard yet");
    assert_eq!(info_json["connector"], Value::Null, "a cell without one");
    assert_eq!(info_json["tee_platform"], "dev");
    assert_eq!(info_json["protocol_version"], "7");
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

/// Port sondy: `GET /started`, `GET /guarded` i `GET /ready` dają 200 `ok` albo 503 z jednym
/// zdaniem z listy, dosłownie (bez końca wiersza); inne ścieżki 404, inne metody 405. Sonda startu
/// komórki nie czeka na strażnika, a sonda startu strażnika daje 200, gdy `serve` ma z nim łącze:
/// po końcu łącza 503, po nowym łączu znowu 200.
#[tokio::test]
async fn the_probe_port_answers_each_path() {
    let started = (Some(200), "ok".to_owned());
    let not_guarded = (Some(503), NOT_GUARDED.to_owned());
    assert_eq!(NOT_GUARDED, "the cell has no guard");
    let cell = Running::start(Reporter::Dev).await;
    assert_eq!(ask(cell.probe, STARTED_PATH).await, started);
    assert_eq!(ask(cell.probe, GUARDED_PATH).await, not_guarded);
    assert_eq!(
        ask(cell.probe, READY_PATH).await,
        (Some(503), "the cell is not ready: no guard".to_owned())
    );

    let guard = link_guard(&cell, 1, vec![ready(GuardStage::AwaitingSecrets)], |_| None).await;
    assert_eq!(ask(cell.probe, STARTED_PATH).await, started);
    assert_eq!(ask(cell.probe, GUARDED_PATH).await, started);
    assert_eq!(
        ask(cell.probe, READY_PATH).await,
        (
            Some(503),
            "the cell is not ready: the guard holds no state key".to_owned()
        )
    );

    cell.unlink().await;
    guard.thread.join().unwrap();
    assert_eq!(ask(cell.probe, STARTED_PATH).await, started);
    assert_eq!(ask(cell.probe, GUARDED_PATH).await, not_guarded);
    let _second = link_guard(&cell, 2, vec![ready(GuardStage::Serving)], |_| None).await;
    assert_eq!(ask(cell.probe, GUARDED_PATH).await, started);
    assert_eq!(ask(cell.probe, READY_PATH).await, started);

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
        (b"HEAD /guarded HTTP/1.1\r\nHost: c\r\n\r\n", 405),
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
    assert_eq!(ask(cell.probe, STARTED_PATH).await.0, Some(200));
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

/// Dopóki pod dochodzi choć do jednego adresu, który polityka zamyka, sonda startu daje 503 i mówi, do
/// którego, więc kubelet nie startuje żadnego następnego kontenera; potem 200, bez restartu komórki.
#[tokio::test]
async fn the_cell_starts_only_in_a_closed_network() {
    let kubelet = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let targets = targets(kubelet.local_addr().unwrap());
    let network = Network::default();
    let probe = listen_probe(0).unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], probe.local_addr().unwrap().port()));
    let cell = Arc::new(Cell {
        reporter: Reporter::Dev,
        binding: Binding::generate().unwrap(),
        inbox: Arc::new(Inbox::new(
            Recipient::told(&ready(GuardStage::AwaitingSecrets)),
            Arc::new(GuardLink::default()),
            Arc::new(FakeOpener::default()),
        )),
        connector: None,
        network: network.clone(),
        pod: PodAddresses::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let served = tokio::spawn(serve(listener, probe, cell, TESTS, std::future::pending()));
    assert_eq!(
        ask(address, STARTED_PATH).await,
        (
            Some(503),
            "the cell still checks whether the network of the pod is closed".to_owned()
        )
    );
    let following = tokio::spawn(async move { network.follow(targets).await });
    let open = "the network of the pod is still open: the cell reaches the kubelet of its node";
    kubelet.accept().await.unwrap();
    for _ in 0..4 {
        kubelet.accept().await.unwrap();
        assert_eq!(
            ask(address, STARTED_PATH).await,
            (Some(503), open.to_owned())
        );
    }
    drop(kubelet);
    following.await.unwrap();
    assert_eq!(
        ask(address, STARTED_PATH).await,
        (Some(200), "ok".to_owned())
    );
    served.abort();
}

#[tokio::test]
async fn the_cell_listens_on_ipv6_and_ipv4_at_once() {
    let listener = listen(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let cell = Arc::new(Cell {
        reporter: Reporter::Dev,
        binding: Binding::generate().unwrap(),
        inbox: Arc::new(Inbox::new(
            Recipient::told(&ready(GuardStage::AwaitingSecrets)),
            Arc::new(GuardLink::default()),
            Arc::new(FakeOpener::default()),
        )),
        connector: None,
        network: Network::default(),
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
    config: aura_guard::config::Config,
    addressee: aura_guard::life::Addressee,
    _directories: GuardDirectories,
}

impl RealGuard {
    /// Konfiguracja strażnika najmu testów.
    fn new() -> RealGuard {
        let directories = GuardDirectories::new();
        let mut variables = directories.variables();
        variables.push(("AURA_CELL_LEASE".to_owned(), lease().to_string()));
        let config = aura_guard::config::Config::read(&korea::envelope::Variables::from_pairs(
            variables
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        ))
        .unwrap();
        RealGuard {
            addressee: aura_guard::life::Addressee::of(&config),
            config,
            _directories: directories,
        }
    }

    /// Uruchamia strażnika na łączu generacji `generation` komórki `cell`; jego życie biegnie
    /// w tle.
    async fn start(&self, cell: &Running, generation: u64) {
        let (deliver, deliveries) = tokio::sync::mpsc::channel(1);
        let aura_guard::life::Started {
            life,
            stage,
            addressee,
            ..
        } = aura_guard::life::start(self.config.clone(), deliveries).unwrap();
        let serve_link = aura_cell::serve_link::ServeLink::new(addressee, stage, deliver).unwrap();
        let (serve_end, guard_end) = aura_cell::control::pair().unwrap();
        tokio::spawn(Arc::clone(&serve_link).push());
        std::thread::spawn(move || serve_link.follow(guard_end));
        tokio::spawn(life);
        cell.follow(generation, serve_end).await;
    }

    /// Pakiet z kluczem stanu [`STATE_KEY`] od nadawcy [`common::SENDER`] dla oferty `quote` z kluczem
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
        let checkpoint = aura_chain_sdk::checkpoint::Delivered {
            height: 70,
            hash: [7; 32],
            operator_signature: None,
        };
        state_key
            .insert(
                aura_chain_sdk::checkpoint::CHECKPOINT_SECRET,
                Zeroizing::new(checkpoint.encode()),
            )
            .unwrap();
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

/// Droga klucza stanu przez prawdziwe części. Nadawca pieczętuje pakiet
/// SDK dla raportu komórki, `serve` otwiera go kluczem HPKE oferty i podaje łączem strażnikowi
/// aury, który bierze klucz i odpowiada dowodem trzymania klucza; jego stan wraca do `/info`.
/// Powtórka pakietu nie przechodzi, a pakiet dla nowej oferty strażnik z kluczem odrzuca.
#[tokio::test(flavor = "multi_thread")]
async fn a_real_package_reaches_a_real_guard() {
    let guard = RealGuard::new();
    let cell = Running::start_for(
        Recipient::of(&guard.config).unwrap(),
        Reporter::Dev,
        Limits {
            pod_secrets: true,
            ..TESTS
        },
        Arc::new(aura_cell::secrets::CellOpener { connector: false }),
        None,
    )
    .await;
    guard.start(&cell, 1).await;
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
    cell.unlink().await;
    first.thread.join().unwrap();
    let quote = call(cell.address, "POST", "/quote", &secrets_quote()).await;
    assert_eq!((quote.status, quote.text().as_str()), (503, "no guard"));
    let answer = deliver(cell.address, &package(&old)).await;
    assert_eq!((answer.status, answer.text().as_str()), (503, "no guard"));
    assert_eq!(readiness(&cell).await, "no guard");
    let info = call(cell.address, "GET", "/info", b"").await.json();
    assert_eq!(info["guard"], Value::Null);

    // Nowy proces strażnika: stary pakiet się nie otwiera, raport ma nowy klucz.
    let _second = link_guard(&cell, 2, vec![ready(GuardStage::AwaitingSecrets)], |_| {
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

/// Bez stanu strażnika albo ze strażnikiem innej komórki `serve` nie daje raportu sekretów ani nie
/// przyjmuje pakietu.
#[tokio::test]
async fn a_guard_without_a_state_or_of_another_cell_takes_no_secrets() {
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

    // Strażnik, którego kontener dostał inną konfigurację niż `serve`, choćby w jednym polu.
    let own = ready(GuardStage::Serving);
    for (generation, other) in (2..).zip([
        Ready {
            lease: lease_at(2),
            ..own.clone()
        },
        Ready {
            service: Service::parse("mania/other").unwrap(),
            ..own.clone()
        },
        Ready {
            config_hash: [5; 32],
            ..own.clone()
        },
        Ready {
            sender: SenderKey::from_bytes(
                ed25519_consensus::SigningKey::from([8; 32])
                    .verification_key()
                    .to_bytes(),
            )
            .unwrap(),
            ..own.clone()
        },
        Ready {
            epoch: 2,
            ..own.clone()
        },
    ]) {
        let _other = link_guard(&cell, generation, vec![other], |_| None).await;
        let answer = deliver(cell.address, &package(&[1; 32])).await;
        assert_eq!(
            (answer.status, answer.text().as_str()),
            (503, "the guard is not the guard of this cell"),
            "{generation}"
        );
        assert_eq!(
            readiness(&cell).await,
            "the guard is not the guard of this cell"
        );
    }

    let answer = call(cell.address, "POST", "/quote", &secrets_quote()).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (503, "the guard is not the guard of this cell")
    );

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
    let answer = deliver(cell.address, &vec![0x5e; MOST_PACKAGE_BYTES + 1]).await;
    assert_eq!(
        (answer.status, answer.text().as_str()),
        (413, "the package is larger than 49152 bytes")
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

/// Łącznik komórki (FW-333, FW-338): prawdziwa część, prawdziwe łącze i atrapa strażnika.
mod connected {
    use super::*;

    use aura_chain_sdk::cell::connections::{Connection, Connections};
    use aura_chain_sdk::cell::connector::KEYS_FOR;
    use aura_chain_sdk::cell::places::Places;
    use aura_chain_sdk::proto::aura::cell::v1::ConnectorSecrets;
    use aura_chain_sdk::proto::aura::keys::v1::{Keyless, Withheld};
    use aura_connector::held::{Held, Keys, system_clock};
    use buffa::Message as _;
    use mirrorboards_chain_sdk::delegation;
    use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::{
        DelegationContent, DelegationKind,
    };

    const SERVICE_KEY: [u8; 32] = [9; 32];
    const PLACES: &str = "schowek=1.2.3.4:443";

    pub(super) fn list() -> Connections {
        let connection = |name: &str, resource| Connection {
            methods: vec!["/aura.xs3.v1.Bucket/GetObject".to_owned()],
            name: name.to_owned(),
            resource: Some(resource),
            service: 9,
            target: "aura/xs3".to_owned(),
        };
        Connections::new(vec![connection("closed", 12), connection("plain", 15)]).unwrap()
    }

    pub(super) fn now() -> u64 {
        system_clock()()
    }

    /// Sekret łącznika komórki z najmem `lease` w dostawie z chwili `issued_at`.
    pub(super) fn secret(lease: &str, issued_at: u64) -> Vec<u8> {
        secret_until(lease, issued_at + KEYS_FOR)
    }

    fn secret_until(lease: &str, expires_at: u64) -> Vec<u8> {
        let key = k256::ecdsa::SigningKey::from_slice(&SERVICE_KEY).unwrap();
        let content = DelegationContent {
            chain_id: "mirrorboards-test".to_owned(),
            identity: 41,
            kind: DelegationKind::DELEGATION_KIND_SERVICE.into(),
            key: key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec(),
            installation: "aura-test".to_owned(),
            lease: lease.to_owned(),
            ..Default::default()
        };
        ConnectorSecrets {
            delegation: delegation::sign(&content, &[7; 32]).unwrap(),
            signing_key: SERVICE_KEY.to_vec(),
            withheld: vec![Withheld {
                resource: 12,
                reason: "role".to_owned(),
                ..Default::default()
            }],
            keyless: vec![Keyless {
                resource: 15,
                ..Default::default()
            }],
            expires_at,
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Komórka z łącznikiem i konfiguracja jej strażnika.
    struct Connected {
        cell: Running,
        guard: RealGuard,
        keys: tempfile::TempDir,
        generation: std::cell::Cell<u64>,
    }

    impl Connected {
        async fn start() -> Connected {
            let guard = RealGuard::new();
            let connector = Arc::new(Connector::new(
                &guard.config,
                list(),
                Some(Places::decode(PLACES, "aura-test").unwrap()),
                system_clock(),
            ));
            // Test dostarcza częściej, niż komórka bierze od jednego nadawcy.
            let limits = Limits {
                pod_secrets: true,
                reports_per_second: 100,
                report_burst: 100,
                ..TESTS
            };
            let cell = Running::start_for(
                Recipient::of(&guard.config).unwrap(),
                Reporter::Dev,
                limits,
                Arc::new(FakeOpener::default()),
                Some(Arc::clone(&connector)),
            )
            .await;
            let keys = tempfile::tempdir().unwrap();
            let listener = aura_connector::socket::listen(&keys.path().join("keys.sock")).unwrap();
            let (user, link) = (rustix::process::getuid().as_raw(), Arc::clone(&cell.link));
            tokio::spawn(async move { connector.run(listener, user, &link).await });
            Connected {
                cell,
                guard,
                keys,
                generation: std::cell::Cell::new(0),
            }
        }

        fn stage(&self, stage: GuardStage) -> Ready {
            let Recipient {
                lease,
                service,
                epoch,
                config_hash,
                sender,
            } = Recipient::of(&self.guard.config).unwrap();
            Ready {
                stage,
                service,
                config_hash,
                lease,
                sender,
                epoch,
            }
        }

        /// Nowe łącze ze strażnikiem w stanach `states`, który na dostawę odpowiada `outcome`.
        async fn guard(&self, states: &[GuardStage], outcome: Outcome) -> FakeGuard {
            self.generation.set(self.generation.get() + 1);
            let states = states.iter().map(|stage| self.stage(*stage)).collect();
            link_guard(&self.cell, self.generation.get(), states, move |_| {
                Some(outcome.clone())
            })
            .await
        }

        /// Dostawa z chwili `issued_at` z sekretem łącznika `connector`.
        async fn deliver(&self, issued_at: u64, connector: &[u8]) -> Answer {
            let quote = call(self.cell.address, "POST", "/quote", &secrets_quote()).await;
            let key = decode(&quote.json()["hpke_key"]);
            let package = [
                &key[..],
                &STATE_KEY[..],
                &issued_at.to_be_bytes()[..],
                &5u64.to_be_bytes()[..],
                connector,
            ]
            .concat();
            deliver(self.cell.address, &package).await
        }

        async fn info(&self) -> Value {
            call(self.cell.address, "GET", "/info", b"").await.json()["connector"].clone()
        }

        /// Czeka, aż stan łącznika w `/info` będzie `want`.
        async fn becomes(&self, want: Value) {
            let mut last = Value::Null;
            for _ in 0..200 {
                last = self.info().await;
                if last == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("{last}, want {want}");
        }

        /// Łącznik tej komórki: jego klucze i zadanie, które je bierze.
        fn connector(&self) -> (Arc<Held>, JoinHandle<()>) {
            let held = Arc::new(Held::new(system_clock()));
            let (path, taken) = (self.keys.path().join("keys.sock"), Arc::clone(&held));
            let task = tokio::spawn(async move {
                aura_connector::link::follow(&path, &taken).await;
            });
            (held, task)
        }
    }

    fn awaiting() -> Value {
        json!({ "state": "awaiting", "issued_at": null, "expires_at": null })
    }

    fn holds(issued_at: u64) -> Value {
        json!({ "state": "held", "issued_at": issued_at, "expires_at": issued_at + KEYS_FOR })
    }

    fn refusal(code: RefusalCode) -> Outcome {
        Outcome::Refused {
            code,
            text: "a test".to_owned(),
        }
    }

    /// Klucze łącznika idą do niego po każdej odpowiedzi, która mówi, że strażnik ma klucz stanu, a po
    /// innej zostają poprzednie. Łącznik po restarcie dostaje te same, a sonda startu widzi łącze.
    #[tokio::test]
    async fn the_connector_has_the_keys_of_the_last_delivery_the_guard_took() {
        let cell = Connected::start().await;
        let _guard = cell
            .guard(
                &[GuardStage::AwaitingSecrets],
                Outcome::Accepted { held: [1; 32] },
            )
            .await;
        let probe = cell.cell.probe;
        assert_eq!(
            ask(probe, CONNECTED_PATH).await,
            (Some(503), NOT_CONNECTED.to_owned())
        );
        assert_eq!(cell.info().await, awaiting());

        // Bez łącznika `serve` ma klucze, a łącznik jeszcze nie.
        let start = now() - 600;
        let lease = lease().to_string();
        let answer = cell.deliver(start, &secret(&lease, start)).await;
        assert_eq!(answer.status, 200, "{}", answer.text());
        assert_eq!(
            cell.info().await,
            json!({ "state": "held", "issued_at": null, "expires_at": start + KEYS_FOR })
        );
        let (held, task) = cell.connector();
        cell.becomes(holds(start)).await;
        assert_eq!(
            ask(probe, CONNECTED_PATH).await,
            (Some(200), PROBE_OK.to_owned())
        );
        let Keys::Held(part) = held.now() else {
            panic!("{held:?}");
        };
        assert_eq!(part.owner.service, SERVICE);
        assert_eq!(part.owner.lease, lease);
        assert_eq!(part.connections.encode(), list().encode());
        assert_eq!(
            part.places.as_ref().map(Places::encode).as_deref(),
            Some(PLACES)
        );
        assert_eq!(part.keys.withheld(12), Some("role"));

        let answers = [
            (Outcome::AlreadyHeld { held: [1; 32] }, 200, true),
            (refusal(RefusalCode::KeyHeld), 409, true),
            (refusal(RefusalCode::IssuedLater), 422, false),
            (refusal(RefusalCode::NotForThisGuard), 422, false),
        ];
        let mut last = start;
        for (at, (outcome, status, taken)) in (1..).zip(answers) {
            let _guard = cell.guard(&[GuardStage::Serving], outcome).await;
            let issued_at = start + 60 * at;
            let answer = cell.deliver(issued_at, &secret(&lease, issued_at)).await;
            assert_eq!(answer.status, status);
            if taken {
                last = issued_at;
            }
            cell.becomes(holds(last)).await;
        }

        // Starsza dostawa, którą strażnik wziął, nie cofa kluczy.
        let _guard = cell
            .guard(
                &[GuardStage::Serving],
                Outcome::AlreadyHeld { held: [1; 32] },
            )
            .await;
        let answer = cell.deliver(start, &secret(&lease, start)).await;
        assert_eq!(answer.status, 200);
        cell.becomes(holds(last)).await;

        task.abort();
        cell.becomes(json!({ "state": "held", "issued_at": null, "expires_at": last + KEYS_FOR }))
            .await;
        assert_eq!(ask(probe, CONNECTED_PATH).await.0, Some(503));
        let (_held, _task) = cell.connector();
        cell.becomes(holds(last)).await;
        cell.cell.stop().await;
    }

    /// Część innej komórki, część w złym zapisie i brak części to odmowa całej dostawy, zanim strażnik
    /// cokolwiek dostanie.
    #[tokio::test]
    async fn a_delivery_with_a_wrong_part_does_not_reach_the_guard() {
        let cell = Connected::start().await;
        let accepted = Outcome::Accepted { held: [1; 32] };
        let guard = cell.guard(&[GuardStage::AwaitingSecrets], accepted).await;
        let start = now();
        let lease = lease().to_string();
        let good = secret(&lease, start);
        for (what, part, says) in [
            ("no part", &[][..], "come together"),
            (
                "another lease",
                &secret(&lease_at(1).to_string(), start),
                "not for the lease",
            ),
            ("cut short", &good[..good.len() - 1], "message"),
            ("of another time", &secret(&lease, start + 60), "expire"),
        ] {
            let answer = cell.deliver(start, part).await;
            let text = answer.text();
            assert_eq!(answer.status, 422, "{what}: {text}");
            assert!(
                text.starts_with("wrong_secrets: ") && text.contains(says),
                "{what}: {text}"
            );
        }
        assert!(guard.taken.try_recv().is_err(), "the guard got a delivery");
        assert_eq!(cell.info().await, awaiting());

        // Próba dodatnia: ta sama droga z dobrą częścią.
        assert_eq!(cell.deliver(start, &good).await.status, 200);
        assert!(guard.taken.recv_timeout(Duration::from_secs(5)).is_ok());

        // Komórka bez łącznika odmawia pakietu z jego częścią, a sonda łącznika nigdy w niej nie przechodzi.
        let plain = Running::for_secrets().await;
        assert_eq!(ask(plain.probe, CONNECTED_PATH).await.0, Some(503));
        let accepted = || Some(Outcome::Accepted { held: [1; 32] });
        let states = vec![ready(GuardStage::AwaitingSecrets)];
        let guard = link_guard(&plain, 1, states, move |_| accepted()).await;
        let quote = call(plain.address, "POST", "/quote", &secrets_quote()).await;
        let key = decode(&quote.json()["hpke_key"]);
        let with_part = [&package(&key)[..], &good].concat();
        let answer = deliver(plain.address, &with_part).await;
        assert_eq!(answer.status, 422);
        assert!(answer.text().starts_with("wrong_secrets: "));
        assert!(guard.taken.try_recv().is_err());
    }

    /// Po terminie `serve` zabiera klucze także łącznikowi, a nie tylko mówi, że minął.
    #[tokio::test]
    async fn expired_keys_leave_the_connector() {
        let cell = Connected::start().await;
        let accepted = Outcome::Accepted { held: [1; 32] };
        let _guard = cell.guard(&[GuardStage::AwaitingSecrets], accepted).await;
        let (held, _task) = cell.connector();
        let start = now();
        let short = secret_until(&lease().to_string(), start + 3);
        assert_eq!(cell.deliver(start, &short).await.status, 200);
        cell.becomes(json!({ "state": "held", "issued_at": start, "expires_at": start + 3 }))
            .await;
        cell.becomes(json!({ "state": "expired", "issued_at": null, "expires_at": null }))
            .await;
        assert!(matches!(held.now(), Keys::Awaiting), "{held:?}");
    }

    /// Wiązanie wskazuje inny najem: klucze znikają z `serve` i z łącznika, a następne wracają dopiero
    /// z dostawą, gdy wiązanie znów wskazuje ten.
    #[tokio::test]
    async fn an_unbound_service_loses_the_keys_of_its_connector() {
        let cell = Connected::start().await;
        let (held, _task) = cell.connector();
        let lease = lease().to_string();
        let start = now() - 600;
        // Strażnik przechodzi w `unbound` zaraz po dostawie, którą wziął.
        let accepted = Outcome::Accepted { held: [1; 32] };
        let states = [GuardStage::Serving, GuardStage::Unbound];
        let _guard = cell.guard(&states, accepted.clone()).await;
        assert_eq!(
            cell.deliver(start, &secret(&lease, start)).await.status,
            200
        );
        cell.becomes(awaiting()).await;
        assert!(matches!(held.now(), Keys::Awaiting), "{held:?}");

        // Dostawa w tym stanie też ich nie daje.
        let next = start + 60;
        let _guard = cell.guard(&[GuardStage::Unbound], accepted.clone()).await;
        assert_eq!(cell.deliver(next, &secret(&lease, next)).await.status, 200);
        cell.becomes(awaiting()).await;

        let _guard = cell.guard(&[GuardStage::Serving], accepted).await;
        assert_eq!(cell.info().await, awaiting());
        let last = next + 60;
        assert_eq!(cell.deliver(last, &secret(&lease, last)).await.status, 200);
        cell.becomes(holds(last)).await;
        assert!(matches!(held.now(), Keys::Held(_)), "{held:?}");
    }
}

/// Oba kontenery komórki jako procesy: nadzorca komórki i nadzorca strażnika, każdy ze swoim
/// dzieckiem.
mod supervised {
    use super::*;

    use rustix::process::{Pid, Signal};

    /// Najdłuższe czekanie na wiersz dziennika, sondę albo koniec procesu: kończy tylko test, który
    /// zawisł; zwykle przychodzą po milisekundach.
    const HUNG: Duration = Duration::from_secs(30);

    /// Wartość pola `name=` w wierszu dziennika.
    fn field<T: std::str::FromStr>(line: &str, name: &str) -> Option<T> {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))?
            .trim_matches('"')
            .parse()
            .ok()
    }

    fn alive(pid: i32) -> bool {
        rustix::process::test_kill_process(Pid::from_raw(pid).unwrap()).is_ok()
    }

    fn signal(pid: i32, signal: Signal) {
        rustix::process::kill_process(Pid::from_raw(pid).unwrap(), signal).unwrap();
    }

    /// Jeden kontener: jego nadzorca jako proces i dziennik ze stderr nadzorcy i dziecka.
    struct Container {
        process: std::process::Child,
        log: Arc<Mutex<String>>,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl Container {
        fn start(arguments: &[&str], environment: &[(String, String)]) -> Container {
            let mut container =
                Container::logging_to(std::process::Stdio::piped(), arguments, environment);
            let stderr = container.process.stderr.take().unwrap();
            let written = Arc::clone(&container.log);
            container.reader = Some(std::thread::spawn(move || {
                use std::io::BufRead;
                for line in io::BufReader::new(stderr).lines().map_while(Result::ok) {
                    let mut log = written.lock().unwrap();
                    log.push_str(&line);
                    log.push('\n');
                }
            }));

            container
        }

        /// Kontener, którego dziennik idzie do `stderr`; test go nie czyta, więc [`Container::log`]
        /// jest pusty.
        fn logging_to(
            stderr: std::process::Stdio,
            arguments: &[&str],
            environment: &[(String, String)],
        ) -> Container {
            let process = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
                .args(arguments)
                .env_clear()
                .envs(environment.iter().map(|(name, value)| (name, value)))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(stderr)
                .spawn()
                .unwrap();

            Container {
                process,
                log: Arc::default(),
                reader: None,
            }
        }

        fn log(&self) -> String {
            self.log.lock().unwrap().clone()
        }

        fn supervisor(&self) -> i32 {
            self.process.id() as i32
        }

        /// Procesy dziecka, które nadzorca uruchomił, po kolei.
        fn children(&self) -> Vec<i32> {
            self.log()
                .lines()
                .filter(|line| line.contains("child started"))
                .filter_map(|line| field(line, "pid"))
                .collect()
        }

        /// Czeka, aż w dzienniku będzie `count` wierszy z `text`, i daje ostatni z nich.
        async fn wait(&self, text: &str, count: usize) -> String {
            let until = tokio::time::Instant::now() + HUNG;
            loop {
                let log = self.log();
                if let Some(line) = log
                    .lines()
                    .filter(|line| line.contains(text))
                    .nth(count - 1)
                {
                    return line.to_owned();
                }
                assert!(
                    tokio::time::Instant::now() < until,
                    "not {count} lines of {text:?}:\n{log}"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// Proces dziecka numer `count`, od 1.
        async fn child(&self, count: usize) -> i32 {
            field(&self.wait("child started", count).await, "pid").unwrap()
        }

        /// Czeka, aż nadzorca się skończy, najwyżej `most`; daje jego stan i cały dziennik.
        fn ended(&mut self, most: Duration) -> (std::process::ExitStatus, String) {
            let until = std::time::Instant::now() + most;
            let status = loop {
                if let Some(status) = self.process.try_wait().unwrap() {
                    break status;
                }
                if std::time::Instant::now() >= until {
                    stop(&mut self.process);
                    panic!("the supervisor did not end in {most:?}:\n{}", self.log());
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            if let Some(reader) = self.reader.take() {
                reader.join().unwrap();
            }
            (status, self.log())
        }
    }

    impl Drop for Container {
        fn drop(&mut self) {
            stop(&mut self.process);
        }
    }

    /// Zatrzymuje nadzorcę `process`: SIGTERM, żeby zakończył też dziecko (SIGKILL zostawiłby je
    /// sierotą z portami i z końcem stderr nadzorcy), a SIGKILL dopiero po czasie nadzorcy na
    /// zatrzymanie.
    fn stop(process: &mut std::process::Child) {
        if let Ok(Some(_)) = process.try_wait() {
            return;
        }
        let pid = Pid::from_raw(process.id() as i32).unwrap();
        let _ = rustix::process::kill_process(pid, Signal::TERM);
        let deadline = std::time::Instant::now()
            + aura_cell::supervisor::STOP_TIMEOUT
            + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = process.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = process.kill();
        let _ = process.wait();
    }

    /// Wolumeny poda: stan i token strażnika i katalog gniazda komórki, i środowisko obu
    /// kontenerów: pełna konfiguracja strażnika, porty od systemu i użytkownik testu jako strażnik.
    struct Pod {
        _volumes: GuardDirectories,
        link: tempfile::TempDir,
        environment: Vec<(String, String)>,
    }

    impl Pod {
        /// Pod komórki dev najmu testów; `environment` uzupełnia albo nadpisuje ustawienia.
        fn new(environment: &[(&str, &str)]) -> Pod {
            let volumes = GuardDirectories::new();
            let link = tempfile::tempdir().unwrap();
            // Pod 127.0.0.2 nikt nie słucha, więc wszystkie trzy adresy odmawiają od razu: polityka już działa.
            let resolver = link.path().join("resolv.conf");
            std::fs::write(&resolver, "nameserver 127.0.0.2\n").unwrap();
            let mut variables = volumes.variables();
            variables.extend(
                [
                    ("AURA_CELL_LEASE", lease().to_string()),
                    ("AURA_CELL_PORT", "0".to_owned()),
                    ("AURA_CELL_GUARD_PORT", "0".to_owned()),
                    ("AURA_CELL_PROBE_PORT", "0".to_owned()),
                    // Testy pytają port sondy z pętli zwrotnej, czyli z samego poda.
                    ("AURA_CELL_POD_PROBES", "1".to_owned()),
                    (
                        "AURA_CELL_SOCKET",
                        link.path().join("cell.sock").to_str().unwrap().to_owned(),
                    ),
                    ("KUBERNETES_SERVICE_HOST", "127.0.0.2".to_owned()),
                    ("KUBERNETES_SERVICE_PORT", "443".to_owned()),
                    ("AURA_CELL_NODE", "127.0.0.2".to_owned()),
                    ("AURA_CELL_RESOLVER", resolver.to_str().unwrap().to_owned()),
                    (
                        "AURA_CELL_GUARD_USER",
                        rustix::process::geteuid().as_raw().to_string(),
                    ),
                    (
                        "AURA_CELL_CONNECTOR_USER",
                        rustix::process::geteuid().as_raw().to_string(),
                    ),
                    (
                        "AURA_CELL_KEYS_SOCKET",
                        link.path().join("keys.sock").to_str().unwrap().to_owned(),
                    ),
                ]
                .map(|(name, value)| (name.to_owned(), value)),
            );
            variables.extend(
                environment
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
            );
            Pod {
                _volumes: volumes,
                link,
                environment: variables,
            }
        }

        /// Kontener komórki z `extra` w środowisku.
        fn cell(&self, extra: &[(&str, &str)]) -> Container {
            let mut environment = self.environment.clone();
            environment.extend(
                extra
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
            );
            Container::start(&[], &environment)
        }

        fn guard(&self) -> Container {
            Container::start(&["guard"], &self.environment)
        }
    }

    const DEV: &[(&str, &str)] = &[("AURA_CELL_DEV", "1")];

    /// Strażnik przyjmuje środowisko, które dają kontenerom testy: bez tego każdy z nich kończyłby się na
    /// konfiguracji, zanim dojdzie do tego, co sprawdza.
    #[test]
    fn the_guard_takes_the_environment_of_the_tests() {
        let [(name, list)] = with_a_connector();
        let pod = Pod::new(&[("AURA_CELL_DEV", "1"), (name, &list)]);
        let environment = pod.environment.iter();
        aura_cell::config::guard_config(
            environment.map(|(name, value)| (name.into(), value.into())),
            0,
        )
        .unwrap();
    }

    /// Porty, które nadzorca komórki związał i zgłosił w dzienniku.
    #[derive(Clone, Copy)]
    struct Ports {
        cell: u16,
        probe: u16,
    }

    async fn ports(cell: &Container) -> Ports {
        let line = cell.wait("holding the ports", 1).await;
        Ports {
            cell: field(&line, "port").unwrap(),
            probe: field(&line, "probe_port").unwrap(),
        }
    }

    async fn guard_port(cell: &Container) -> u16 {
        field(
            &cell.wait("holding the port of the guard", 1).await,
            "guard_port",
        )
        .unwrap()
    }

    fn local(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// Czeka, aż sonda `path` odpowie 200 `ok`.
    async fn passes(container: &Container, probe: u16, path: &str) {
        let until = tokio::time::Instant::now() + HUNG;
        let mut last = "no attempt".to_owned();
        while tokio::time::Instant::now() < until {
            let answer = tokio::time::timeout_at(until, async {
                let mut stream = TcpStream::connect(local(probe)).await?;
                stream
                    .write_all(format!("GET {path} HTTP/1.1\r\nHost: cell\r\n\r\n").as_bytes())
                    .await?;
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await?;
                Ok::<_, io::Error>(String::from_utf8_lossy(&answer).into_owned())
            })
            .await;
            match answer {
                Ok(Ok(answer)) if answer.starts_with("HTTP/1.1 200 ") => {
                    assert!(answer.ends_with("\r\n\r\nok"), "{answer:?}");
                    return;
                }
                answer => last = format!("{answer:?}"),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "{path} on {probe} did not pass (last: {last}):\n{}",
            container.log()
        );
    }

    /// Czeka, aż strażnik odpowie na swoim porcie na sondę zdrowia gRPC (HTTP/1.1 dostaje od niego
    /// dowolną odpowiedź HTTP): połączenie obsługuje proces, a nie sama kolejka gniazda.
    async fn guarded(guard: &Container, port: u16) {
        let until = tokio::time::Instant::now() + HUNG;
        loop {
            let answer = tokio::time::timeout(Duration::from_secs(2), async {
                let mut stream = TcpStream::connect(local(port)).await?;
                stream
                    .write_all(b"GET / HTTP/1.1\r\nHost: guard\r\nConnection: close\r\n\r\n")
                    .await?;
                let mut answer = [0; 5];
                stream.read_exact(&mut answer).await?;
                Ok::<_, io::Error>(answer)
            })
            .await;
            if matches!(answer, Ok(Ok(answer)) if &answer == b"HTTP/") {
                return;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "the guard does not answer on {port} ({answer:?}):\n{}",
                guard.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Czy port jest zajęty dla gniazda `domain` (`only_v6` dla IPv6) z `SO_REUSEADDR` i, gdy
    /// `reuse_port`, z `SO_REUSEPORT` tego samego użytkownika.
    fn taken(port: u16, v6: Option<bool>, reuse_port: bool) -> bool {
        match bind(port, v6, reuse_port) {
            Ok(_) => false,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => true,
            Err(error) => panic!("bind {port}: {error}"),
        }
    }

    /// Gniazdo najemcy na `port`.
    fn bind(port: u16, v6: Option<bool>, reuse_port: bool) -> io::Result<socket2::Socket> {
        use socket2::{Domain, Socket, Type};
        let (domain, address) = match v6 {
            None => (Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], port))),
            Some(_) => (
                Domain::IPV6,
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
            ),
        };
        let socket = Socket::new(domain, Type::STREAM, None)?;
        if let Some(only) = v6 {
            socket.set_only_v6(only)?;
        }
        socket.set_reuse_address(true)?;
        if reuse_port {
            rustix::net::sockopt::set_socket_reuseport(&socket, true)?;
        }
        socket.bind(&address.into())?;
        socket.listen(8)?;
        Ok(socket)
    }

    const FAMILIES: [(Option<bool>, bool); 5] = [
        (None, false),
        (Some(true), false),
        (Some(false), false),
        (None, true),
        (Some(false), true),
    ];

    fn all_taken(ports: &[u16]) {
        for port in ports {
            for (v6, reuse_port) in FAMILIES {
                assert!(
                    taken(*port, v6, reuse_port),
                    "the port {port} is free (v6 {v6:?}, reuse_port {reuse_port})"
                );
            }
        }
    }

    /// Po awarii `serve` porty zostają przy nadzorcy przez całą przerwę: nikt obok (IPv4, IPv6
    /// osobno i dual-stack, także z `SO_REUSEPORT` tego samego użytkownika) ich nie zwiąże.
    /// Połączenie z przerwy czeka w kolejce gniazda i obsługuje je nowe `serve`. Strażnik zostaje
    /// ten sam: bierze port od nowego `serve` i ma z nim nowe łącze. SIGTERM kończy oba kontenery.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_ports_stay_with_the_supervisor_while_serve_comes_back() {
        let pod = Pod::new(&[]);
        let mut cell = pod.cell(DEV);
        let mut guard = pod.guard();
        let ports = ports(&cell).await;
        let port = guard_port(&cell).await;
        passes(&cell, ports.probe, GUARDED_PATH).await;
        guarded(&guard, port).await;
        let guarding = guard.child(1).await;

        signal(cell.child(1).await, Signal::KILL);
        let mut waiting = None;
        let mut checks = 0;
        while cell.children().len() < 2 {
            all_taken(&[ports.cell, ports.probe, port]);
            if waiting.is_none() {
                waiting = Some(TcpStream::connect(local(ports.cell)).await.unwrap());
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

        guard.wait("the link to serve ended", 1).await;
        passes(&cell, ports.probe, GUARDED_PATH).await;
        guarded(&guard, port).await;
        assert_eq!(guard.children(), [guarding], "{}", guard.log());

        // Nadzorca przekazuje SIGTERM dziecku, więc kończy się od razu, a nie po czasie nadzorcy
        // na zatrzymanie (10 s) i SIGKILL. Strażnik ma jeszcze `shutdown_notice` swojego serwera.
        let serving = cell.child(2).await;
        for (container, child) in [(&mut guard, guarding), (&mut cell, serving)] {
            signal(container.supervisor(), Signal::TERM);
            let (status, log) = container.ended(Duration::from_secs(5));
            assert!(status.success(), "{status:?}\n{log}");
            assert!(!log.contains("did not stop"), "{log}");
            assert!(!alive(child), "a child outlived its supervisor");
        }
    }

    /// Strażnik, który padnie, wraca sam i bierze port od tego samego `serve`; port jest przez
    /// cały czas przy nadzorcy komórki, a sonda startu strażnika mówi, kiedy łącza nie ma.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_guard_comes_back_and_serve_stays() {
        let pod = Pod::new(&[]);
        let cell = pod.cell(DEV);
        let ports = ports(&cell).await;
        let port = guard_port(&cell).await;
        passes(&cell, ports.probe, STARTED_PATH).await;
        assert_eq!(
            ask(local(ports.probe), GUARDED_PATH).await,
            (Some(503), NOT_GUARDED.to_owned())
        );
        let guard = pod.guard();
        passes(&cell, ports.probe, GUARDED_PATH).await;
        let serving = cell.child(1).await;

        signal(guard.child(1).await, Signal::KILL);
        cell.wait("the link to the guard ended", 1).await;
        while guard.children().len() < 2 {
            all_taken(&[port]);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        cell.wait("a link to the guard generation=2", 1).await;
        passes(&cell, ports.probe, GUARDED_PATH).await;
        guarded(&guard, port).await;
        assert_eq!(cell.children(), [serving], "{}", cell.log());
    }

    /// Kontener komórki, który wstaje od nowa, odzyskuje port strażnika, choć strażnik trzymał go
    /// jeszcze po poprzednim: strażnik zamyka go z końcem łącza. Strażnik zostaje ten sam.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_container_of_the_cell_takes_the_port_back_from_the_guard() {
        let port = {
            let socket = bind(0, Some(false), false).unwrap();
            socket.local_addr().unwrap().as_socket().unwrap().port()
        };
        let pod = Pod::new(&[("AURA_CELL_GUARD_PORT", &port.to_string())]);
        let mut former = pod.cell(DEV);
        let guard = pod.guard();
        passes(&former, ports(&former).await.probe, GUARDED_PATH).await;
        guarded(&guard, port).await;
        let guarding = guard.child(1).await;

        // Koniec kontenera to koniec wszystkich jego procesów naraz.
        signal(former.supervisor(), Signal::KILL);
        signal(former.child(1).await, Signal::KILL);
        former.ended(HUNG);
        let cell = pod.cell(DEV);
        let probe = ports(&cell).await.probe;
        passes(&cell, probe, STARTED_PATH).await;
        assert_eq!(guard_port(&cell).await, port);
        passes(&cell, probe, GUARDED_PATH).await;
        guarded(&guard, port).await;
        assert_eq!(guard.children(), [guarding], "{}", guard.log());
    }

    /// Połączenie łącznika z gniazdem pytań `path`, na którym strażnik odpowiedział początkiem HTTP/2
    /// z najwyżej tyloma pytaniami naraz, ile daje łącznikowi. Próbuje, aż ktoś odpowie, najwyżej [`HUNG`];
    /// potem mówi, co było na końcu, i pokazuje dzienniki `containers`.
    async fn answered(path: &Path, containers: &[&Container]) -> tokio::net::UnixStream {
        let until = tokio::time::Instant::now() + HUNG;
        loop {
            let answer = tokio::time::timeout_at(until, async {
                let mut stream = tokio::net::UnixStream::connect(path).await?;
                // Początek klienta z pustą ramką SETTINGS; serwer odpowiada najpierw swoją.
                stream
                    .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
                    .await?;
                let mut head = [0; 9];
                stream.read_exact(&mut head).await?;
                assert_eq!(head[3], 4, "the first frame is SETTINGS");
                let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                let mut settings = vec![0; usize::try_from(length).unwrap()];
                stream.read_exact(&mut settings).await?;
                Ok::<_, io::Error>((stream, settings))
            })
            .await;
            let last = match answer {
                Ok(Ok((stream, settings))) => {
                    // SETTINGS_MAX_CONCURRENT_STREAMS to ustawienie 3.
                    let most = [
                        &[0, 3][..],
                        &aura_guard::local::CONNECTOR_STREAMS.to_be_bytes(),
                    ];
                    assert!(settings.chunks(6).any(|setting| setting == most.concat()));
                    return stream;
                }
                last => format!("{last:?}"),
            };
            // `timeout_at` pyta najpierw połączenie, a zegar dopiero, gdy ono czeka: połączenie, które pada od
            // razu, nigdy nie przekracza terminu.
            if tokio::time::Instant::now() >= until {
                let logs: Vec<String> = containers.iter().map(|one| one.log()).collect();
                panic!(
                    "no answer on the socket of the questions (last: {last}):\n{}",
                    logs.join("\n")
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Czekanie na odpowiedź kończy się w swoim czasie także wtedy, gdy każde połączenie pada od razu.
    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "no answer on the socket of the questions (last: Ok(Err(")]
    async fn a_wait_for_an_answer_ends_though_every_connection_fails_at_once() {
        let empty = tempfile::tempdir().unwrap();
        let path = empty.path().join("ledger.sock");
        tokio::time::timeout(2 * HUNG, answered(&path, &[]))
            .await
            .expect("the wait ended in its time");
    }

    /// Czeka na koniec połączenia `stream`.
    async fn ends(mut stream: tokio::net::UnixStream) {
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(HUNG, stream.read_to_end(&mut rest))
            .await
            .expect("the end of the connection of the connector");
    }

    /// Lista połączeń usługi w środowisku poda.
    fn with_a_connector() -> [(&'static str, String); 1] {
        let list = super::connected::list().encode();
        [(aura_chain_sdk::cell::connections::CONNECTOR_LIST, list)]
    }

    /// Strażnik odpowiada łącznikowi na gnieździe, które podało mu `serve`, także po restarcie `serve`
    /// (nowe gniazdo) i po własnym (to samo). Koniec łącza kończy połączenie, które strażnik już przyjął.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_connector_asks_the_guard_after_a_restart_of_either_side() {
        let [(name, list)] = with_a_connector();
        let pod = Pod::new(&[(name, &list)]);
        let path = pod.link.path().join("ledger.sock");
        let cell = pod.cell(DEV);
        let guard = pod.guard();
        let first = answered(&path, &[&cell, &guard]).await;
        let guarding = guard.child(1).await;

        signal(cell.child(1).await, Signal::KILL);
        ends(first).await;
        let second = answered(&path, &[&cell, &guard]).await;
        let serving = cell.child(2).await;
        assert_eq!(guard.children(), [guarding], "{}", guard.log());

        signal(guarding, Signal::KILL);
        ends(second).await;
        let _third = answered(&path, &[&cell, &guard]).await;
        assert_eq!(guard.children().len(), 2, "{}", guard.log());
        assert_eq!(cell.children().last(), Some(&serving), "{}", cell.log());
    }

    /// Na gnieździe pytań strażnik odpowiada tylko użytkownikowi łącznika.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_user_than_the_connector_gets_no_answer_of_the_guard() {
        let other = (rustix::process::geteuid().as_raw() + 1).to_string();
        let [(name, list)] = with_a_connector();
        let pod = Pod::new(&[(name, &list), ("AURA_CELL_CONNECTOR_USER", &other)]);
        let cell = pod.cell(DEV);
        let guard = pod.guard();
        passes(&cell, ports(&cell).await.probe, GUARDED_PATH).await;
        let path = pod.link.path().join("ledger.sock");
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(HUNG, stream.read_to_end(&mut got))
            .await
            .expect("the guard closes the connection")
            .unwrap();
        assert_eq!(got, b"");
        guard.wait(&format!("is not {other}"), 1).await;
    }

    /// Komórka bez łącznika nie ma jego gniazd, a strażnik działa jak zwykle.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_without_a_connector_has_no_socket_for_its_questions() {
        let pod = Pod::new(&[]);
        let cell = pod.cell(DEV);
        let guard = pod.guard();
        passes(&cell, ports(&cell).await.probe, GUARDED_PATH).await;
        guarded(&guard, guard_port(&cell).await).await;
        for name in ["keys.sock", "ledger.sock"] {
            assert!(!pod.link.path().join(name).exists(), "{name}");
        }
    }

    /// Port strażnika, który zajął najemca, nie kończy komórki: raport i sonda startu działają,
    /// a sonda startu strażnika czeka, aż port wróci.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_guard_port_of_the_tenant_holds_only_the_guard() {
        for v6 in [None, Some(true)] {
            let tenant = bind(0, v6, false).unwrap();
            let port = tenant.local_addr().unwrap().as_socket().unwrap().port();
            let pod = Pod::new(&[("AURA_CELL_GUARD_PORT", &port.to_string())]);
            let cell = pod.cell(DEV);
            let guard = pod.guard();
            let ports = ports(&cell).await;
            passes(&cell, ports.probe, STARTED_PATH).await;
            cell.wait("the port of the guard is taken; waiting for it", 1)
                .await;
            guard.wait("waiting for the cell", 1).await;
            assert_eq!(
                ask(local(ports.probe), GUARDED_PATH).await,
                (Some(503), NOT_GUARDED.to_owned())
            );
            assert_eq!(
                call(local(ports.cell), "GET", "/info", b"").await.status,
                200
            );

            drop(tenant);
            passes(&cell, ports.probe, GUARDED_PATH).await;
            guarded(&guard, port).await;
            assert_eq!(cell.children().len(), 1, "{}", cell.log());
        }
    }

    /// Proces innego użytkownika niż strażnik nie dostaje portu ani łącza, choć dosięgnie gniazda.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_user_gets_no_port_of_the_guard() {
        let other = (rustix::process::geteuid().as_raw() + 1).to_string();
        let pod = Pod::new(&[("AURA_CELL_GUARD_USER", &other)]);
        let cell = pod.cell(DEV);
        let guard = pod.guard();
        cell.wait(&format!("is not the guard ({other})"), 2).await;
        guard.wait("no port of the guard from the cell", 1).await;
        assert_eq!(
            ask(local(ports(&cell).await.probe), GUARDED_PATH).await,
            (Some(503), NOT_GUARDED.to_owned())
        );
        assert!(!guard.log().contains("guarding"), "{}", guard.log());
    }

    /// Strażnik z inną konfiguracją niż `serve` ma łącze, ale `serve` nie bierze go za swojego.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_guard_of_another_configuration_is_not_the_guard_of_the_cell() {
        let pod = Pod::new(&[]);
        let cell = pod.cell(&[("AURA_CELL_DEV", "1"), ("AURA_GUARD_EPOCH", "2")]);
        let _guard = pod.guard();
        let probe = ports(&cell).await.probe;
        passes(&cell, probe, GUARDED_PATH).await;
        becomes(
            &cell,
            probe,
            "the cell is not ready: the guard is not the guard of this cell",
        )
        .await;
    }

    /// Czeka, aż sonda gotowości powie 503 `expected`.
    async fn becomes(cell: &Container, probe: u16, expected: &str) {
        let expected = (Some(503), expected.to_owned());
        let until = tokio::time::Instant::now() + HUNG;
        loop {
            let answer = ask(local(probe), READY_PATH).await;
            if answer == expected {
                return;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "the readiness did not become {expected:?} (last: {answer:?})\n{}",
                cell.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// `serve`, które pada od razu (tu: brak configfs-tsm), wraca coraz rzadziej: w 2 s najwyżej
    /// kilka startów, a nie pętla.
    #[tokio::test]
    async fn a_child_that_fails_at_once_comes_back_ever_slower() {
        let cell = Pod::new(&[]).cell(&[]);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let starts = cell.children().len();
        assert!(
            (3..=6).contains(&starts),
            "{starts} starts in 2 s:\n{}",
            cell.log()
        );
    }

    /// Nadzorca ze złą konfiguracją kończy się błędem z powodem, bez dziecka, w każdym z kontenerów. Nadzorca
    /// komórki wiąże porty wcześniej (pierwszy krok, przed czymkolwiek wolnym), a z jego końcem
    /// porty wracają.
    #[test]
    fn a_supervisor_of_a_bad_configuration_ends_without_a_child() {
        const BOTH: &[&str] = &["", "guard"];
        const CELL: &[&str] = &[""];
        for (what, containers, environment, reason) in [
            (
                "a bad lease",
                BOTH,
                ("AURA_CELL_LEASE", "not a lease"),
                "the configuration of the guard: AURA_CELL_LEASE: not a lease of the chain",
            ),
            (
                "a bad source",
                CELL,
                ("AURA_CELL_DEV", "2"),
                r#"AURA_CELL_DEV is "2"; it is 1 or unset"#,
            ),
            (
                "an address of the guard from its operator",
                BOTH,
                ("KOREA_SERVER_LISTEN", "[::]:0"),
                "KOREA_SERVER_LISTEN is set by the cell, not by its operator",
            ),
            (
                "a variable the guard does not know",
                BOTH,
                ("AURA_GUARD_UNKNOWN", "1"),
                "the configuration of the guard: the guard does not know AURA_GUARD_UNKNOWN:",
            ),
            (
                "a bad permission of probes from the pod",
                CELL,
                ("AURA_CELL_POD_PROBES", "yes"),
                r#"AURA_CELL_POD_PROBES is "yes"; it is 1 or unset"#,
            ),
            (
                "a bad user of the guard",
                CELL,
                ("AURA_CELL_GUARD_USER", "guard"),
                r#"AURA_CELL_GUARD_USER is "guard"; it is a number of a user or unset"#,
            ),
            (
                "a sender of small order",
                BOTH,
                (
                    "AURA_GUARD_SENDER",
                    "0100000000000000000000000000000000000000000000000000000000000000",
                ),
                r#"the configuration of the guard: AURA_GUARD_SENDER is "0100000000000000000000000000000000000000000000000000000000000000", not 64 lowercase hex digits of a point of edwards25519 in its one encoding, outside its small subgroup"#,
            ),
        ] {
            let pod = Pod::new(&[("AURA_CELL_DEV", "1"), environment]);
            for container in containers {
                let what = format!("{what} {container:?}");
                let mut supervisor = match *container {
                    "" => pod.cell(&[]),
                    _ => pod.guard(),
                };
                let (status, log) = supervisor.ended(HUNG);
                assert!(!status.success(), "{what}: {status:?}\n{log}");
                assert!(log.contains(reason), "{what}: not {reason:?}\n{log}");
                assert_eq!(
                    log.contains("holding the ports"),
                    container.is_empty(),
                    "{what}:\n{log}"
                );
                assert!(!log.contains("child started"), "{what}:\n{log}");
            }
        }
    }

    /// Nadzorca, któremu ktoś w podzie zajął port komórki albo sondy, kończy się błędem, który to
    /// mówi, bez wiersza `holding the ports` i bez dziecka: port, który trzyma aura-cell, jest jej
    /// przez całe życie procesu, więc dostawca, który pyta o raport tylko komórkę po sondzie startu
    /// na tym porcie, nie trafi w cudzy serwer.
    #[test]
    fn a_supervisor_whose_port_the_tenant_took_ends() {
        // Najemca na `[::]` tylko IPv6 i na `0.0.0.0`: komórka słucha w obu rodzinach naraz.
        for variable in ["AURA_CELL_PORT", "AURA_CELL_PROBE_PORT"] {
            for v6 in [Some(true), None] {
                let tenant = bind(0, v6, false).unwrap();
                let port = tenant.local_addr().unwrap().as_socket().unwrap().port();
                let what = format!("{variable} (IPv6 {v6:?})");
                let pod = Pod::new(&[("AURA_CELL_DEV", "1"), (variable, &port.to_string())]);
                let (status, log) = pod.cell(&[]).ended(HUNG);
                assert!(!status.success(), "{what}: {status:?}\n{log}");
                // Numer błędu, nie jego tekst: tekst zależy od biblioteki C.
                let in_use = format!("os error {}", rustix::io::Errno::ADDRINUSE.raw_os_error());
                assert!(
                    log.contains(&in_use),
                    "{what}: no word of the port in use\n{log}"
                );
                for never in ["holding the ports", "child started"] {
                    assert!(!log.contains(never), "{what}: {never}\n{log}");
                }
            }
        }
    }

    /// `serve` z `AURA_CELL_PORT=0` albo `AURA_CELL_PROBE_PORT=0` odmawia: port od systemu zna
    /// tylko nadzorca, który podaje dziecku port związany.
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

    /// `serve` nie wiąże portu samo: bez gniazda sterującego z nasłuchującymi gniazdami TCP na
    /// swoich portach się nie uruchamia i mówi, czego mu brakuje.
    #[test]
    fn serve_without_the_sockets_of_its_supervisor_does_not_start() {
        use aura_cell::control::{self, Control};

        let socket = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (listener, probe) = (socket(), socket());
        let port = listener.local_addr().unwrap().port();
        let probe_port = probe.local_addr().unwrap().port();
        let clone = |socket: &std::net::TcpListener| OwnedFd::from(socket.try_clone().unwrap());

        // Gniazdo sterujące z jedną wiadomością; koniec nadzorcy zostaje otwarty.
        let mut open = Vec::new();
        let mut told = |message: Control| {
            let (supervisor, child) = control::pair().unwrap();
            control::send(&supervisor, message).unwrap();
            open.push(supervisor);
            std::process::Stdio::from(child)
        };
        let other = socket();
        let other_port = other.local_addr().unwrap().port();
        let on_another_port = told(Control::Cell([other.into(), clone(&probe)]));
        let swapped = told(Control::Cell([clone(&probe), clone(&listener)]));
        let of_the_guard = told(Control::Guard(clone(&listener)));
        // Gniazdo sterujące bez wiadomości: nadzorca zamknął swój koniec.
        let (closed, silent) = control::pair().unwrap();
        drop(closed);

        let refused =
            |error: rustix::io::Errno| format!("the control socket: {}", io::Error::from(error));
        let on_the_port =
            |other: u16| format!("the inherited socket is on the port {other}, not {port}");
        let not_the_sockets = "the first message of the supervisor is not the sockets of the cell";
        let pod = Pod::new(DEV);
        for (what, stdin, reason) in [
            (
                "no socket",
                std::process::Stdio::null(),
                refused(rustix::io::Errno::NOTSOCK),
            ),
            (
                "a file",
                std::process::Stdio::from(tempfile::tempfile().unwrap()),
                refused(rustix::io::Errno::NOTSOCK),
            ),
            (
                "the listener itself",
                std::process::Stdio::from(clone(&listener)),
                refused(rustix::io::Errno::NOTCONN),
            ),
            (
                "a listener on another port",
                on_another_port,
                on_the_port(other_port),
            ),
            ("the listeners swapped", swapped, on_the_port(probe_port)),
            (
                "the socket of the guard first",
                of_the_guard,
                not_the_sockets.to_owned(),
            ),
            (
                "no message",
                std::process::Stdio::from(silent),
                not_the_sockets.to_owned(),
            ),
        ] {
            let mut serve = std::process::Command::new(env!("CARGO_BIN_EXE_aura-cell"))
                .arg("serve")
                .env_clear()
                .envs(pod.environment.iter().map(|(name, value)| (name, value)))
                .env("AURA_CELL_PORT", port.to_string())
                .env("AURA_CELL_PROBE_PORT", probe_port.to_string())
                .stdin(stdin)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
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
            }
            let output = serve.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                status.is_some_and(|status| !status.success()),
                "{what}: serve started\n{stderr}"
            );
            assert!(stderr.contains(&reason), "{what}: not {reason:?}\n{stderr}");
        }
    }

    /// Wolny port i gniazdo, które go trzyma. Gniazdo nie słucha i ma `SO_REUSEADDR`, więc nadzorca
    /// zwiąże ten sam port, a system nie da go nikomu, kto prosi o dowolny.
    fn reserved() -> (socket2::Socket, u16) {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        socket.set_reuse_address(true).unwrap();
        let any = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
        socket.bind(&any.into()).unwrap();
        let port = socket.local_addr().unwrap().as_socket().unwrap().port();
        (socket, port)
    }

    /// Komórka z dziennikiem w `stderr` odpowiada na wywołanie i kończy się po SIGTERM kodem 0.
    /// Portów nie da się wtedy wyczytać z dziennika, więc wybiera je test.
    async fn serves_and_ends(stderr: std::process::Stdio) {
        let ((_cell, port), (_probe, probe)) = (reserved(), reserved());
        let pod = Pod::new(&[
            ("AURA_CELL_DEV", "1"),
            ("AURA_CELL_PORT", &port.to_string()),
            ("AURA_CELL_PROBE_PORT", &probe.to_string()),
        ]);
        let mut cell = Container::logging_to(stderr, &[], &pod.environment);
        let until = tokio::time::Instant::now() + HUNG;
        while TcpStream::connect(local(probe)).await.is_err() {
            if let Some(status) = cell.process.try_wait().unwrap() {
                panic!("the supervisor ended before the cell answered: {status}");
            }
            assert!(
                tokio::time::Instant::now() < until,
                "no one holds the port of the probe"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        passes(&cell, probe, STARTED_PATH).await;
        let answer = call(local(port), "GET", "/info", b"").await;
        assert_eq!(answer.status, 200);

        signal(cell.supervisor(), Signal::TERM);
        let (status, _) = cell.ended(HUNG);
        assert_eq!(status.code(), Some(0), "{status}");
    }

    /// Każdy zapis na `/dev/full` kończy się błędem braku miejsca.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_whose_log_is_full_serves_and_ends() {
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap();
        serves_and_ends(full.into()).await;
    }

    /// Zapis do potoku, którego nikt już nie czyta, kończy się błędem.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cell_whose_log_has_no_reader_serves_and_ends() {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        serves_and_ends(writer.into()).await;
    }

    /// Port sondy odpowiada dopiero `serve`, które zbudowało swój serwer TLS: port trzymany przez
    /// nadzorcę, gdy `serve` pada przed serwerem TLS (tu bez configfs), przyjmuje połączenie do
    /// kolejki, ale milczy, więc sonda kubeleta kończy się swoim limitem, a nie sukcesem.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_probe_port_without_serve_is_silent() {
        let failing = Pod::new(&[]).cell(&[]);
        failing.child(1).await;
        let mut stream = TcpStream::connect(local(ports(&failing).await.probe))
            .await
            .unwrap();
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

    /// Dziecko każdego kontenera pada pierwsze przy braku pamięci, a ani dziecka, ani nadzorcy nie
    /// da się zrzucić ani podejrzeć (`/proc/<pid>/environ` nieczytelne dla innych procesów tego
    /// użytkownika). Sonda gotowości czeka na klucz stanu strażnika, którego bez dostawy nie ma.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_children_go_first_when_memory_runs_out_and_no_process_can_be_read() {
        let pod = Pod::new(&[("AURA_GUARD_EPOCH", "7")]);
        let cell = pod.cell(DEV);
        let guard = pod.guard();
        let probe = ports(&cell).await.probe;
        passes(&cell, probe, GUARDED_PATH).await;
        for container in [&cell, &guard] {
            let child = container.child(1).await;
            let adj = std::fs::read_to_string(format!("/proc/{child}/oom_score_adj")).unwrap();
            assert_eq!(adj.trim(), "1000");
            for process in [child, container.supervisor()] {
                // Proces, którego nie wolno zrzucić, ma pliki /proc roota.
                use std::os::linux::fs::MetadataExt as _;
                let environ = std::fs::metadata(format!("/proc/{process}/environ")).unwrap();
                assert_eq!(environ.st_uid(), 0, "{process}");
                if !rustix::process::geteuid().is_root() {
                    let environ = std::fs::read(format!("/proc/{process}/environ"));
                    assert!(
                        environ
                            .as_ref()
                            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied),
                        "the environment of {process} is readable: {environ:?}"
                    );
                }
            }
            if rustix::process::geteuid().is_root() {
                // Gniazdo sterujące nie zostaje na stdin dziecka.
                let stdin = std::fs::read_link(format!("/proc/{child}/fd/0")).unwrap();
                assert_eq!(stdin, Path::new("/dev/null"), "{child}");
            }
        }
        becomes(
            &cell,
            probe,
            "the cell is not ready: the guard holds no state key",
        )
        .await;
    }

    /// Kontener łącznika: program dostaje odmowę z powodem, zanim łącznik ma klucze, i z nimi; restart
    /// samego dziecka łącznika nie wymaga niczego od komórki ani od programu poza nowym połączeniem.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_container_of_the_connector_takes_calls_and_keys() {
        use aura_connector::held::{Held, system_clock};
        use aura_connector::link::Feed;
        use aura_connector::part::{Owner, Part};

        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let user = rustix::process::getuid().as_raw();
        let set = |name: &str, value: String| (format!("AURA_CELL_{name}"), value);
        let mut container = Container::start(
            &["connector"],
            &[
                set("KEYS_SOCKET", path("keys.sock").display().to_string()),
                set(
                    "CONNECTOR_SOCKET",
                    path("connector.sock").display().to_string(),
                ),
                set("PROGRAM_USER", user.to_string()),
            ],
        );
        container.wait("taking the calls of the program", 1).await;
        let refusal = async || {
            let mut stream = tokio::net::UnixStream::connect(path("connector.sock")).await?;
            let call = "POST /aura.xs3.v1.Bucket/GetObject HTTP/1.1\r\nHost: aura-connector\r\nContent-Type: application/proto\r\nContent-Length: 0\r\nAura-Connection: closed\r\nConnection: close\r\n\r\n";
            stream.write_all(call.as_bytes()).await?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await?;
            io::Result::Ok(answer)
        };
        let answer = refusal().await.unwrap();
        assert!(
            answer.contains("aura-connect-refusal: not_ready"),
            "{answer}"
        );

        // Strona komórki wstaje później niż łącznik.
        let start = super::connected::now();
        let lease = lease().to_string();
        let owner = Owner {
            installation: "aura-test".to_owned(),
            chain_id: "mirrorboards-test".to_owned(),
            service: SERVICE.to_owned(),
            lease: lease.clone(),
        };
        let secret = super::connected::secret(&lease, start);
        let list = super::connected::list().encode();
        let held = Arc::new(Held::new(system_clock()));
        held.keep(Part::new(&secret, &list, None, start, owner).unwrap())
            .unwrap();
        let feed = Arc::new(Feed::new(held));
        let listener = aura_connector::socket::listen(&path("keys.sock")).unwrap();
        let mut told = feed.told();
        let served = Arc::clone(&feed);
        tokio::spawn(async move { served.serve(&listener, user).await });

        for child in 1..=2 {
            let took = told.wait_for(|told| told.issued_at == Some(start));
            tokio::time::timeout(HUNG, took)
                .await
                .expect("the connector takes its keys")
                .unwrap();
            let answer = refusal().await.unwrap();
            assert!(
                answer.contains("aura-connect-refusal: withheld"),
                "{answer}"
            );
            assert!(answer.contains("the resource: role"), "{answer}");
            if child == 1 {
                signal(container.child(1).await, Signal::KILL);
                let gone = told.wait_for(|told| !told.connected);
                tokio::time::timeout(HUNG, gone)
                    .await
                    .expect("the end of the link")
                    .unwrap();
                container.wait("taking the calls of the program", 2).await;
            }
        }

        // Zatrzymanie kontenera kończy i nadzorcę, i dziecko.
        let child = container.child(2).await;
        signal(container.supervisor(), Signal::TERM);
        let (status, log) = container.ended(HUNG);
        assert!(status.success(), "{log}");
        assert!(!alive(child));
        assert!(
            !log.contains("signing_key") && !log.contains("9, 9, 9"),
            "{log}"
        );
    }
}

/// SPKI z odpowiedzi jako klucz P-384 o stałej długości.
fn spki_of(spki: &[u8]) -> [u8; SPKI_BYTES] {
    spki.try_into().expect("an SPKI of a P-384 key")
}
