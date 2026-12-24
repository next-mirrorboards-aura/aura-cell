//! Serwer HTTPS komórki (tylko Linux): HTTP/1.1 przez TLS z kluczem [`Binding`].
//!
//! - `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>,
//!   "secrets": <bool, domyślnie false>}` daje `{"report", "cert_chain", "tee_platform",
//!   "auxblob", "tls_bound"}`; `report_data` raportu to [`nonce_data`] najmu komórki i nonce
//!   albo, z `bind_tls`, [`tls_data`](aura_chain_sdk::cell::report_data::tls_data) najmu, klucza
//!   i nonce (FW-279). Z `secrets` (domena sekretów, FW-304) `report_data` to [`secrets_data`]
//!   najmu, usługi strażnika, zestawu [`Suite::One`], klucza
//!   oferty i nonce, a odpowiedź niesie jeszcze `"hpke_key"` (base64) i `"expires_in"` (sekundy
//!   życia klucza). `bind_tls` i `secrets` razem to 400. Nieznane pola to 400. Odpowiedź nie niesie
//!   najmu: klient bierze go z własnego zapytania albo z łańcucha.
//! - `POST /secrets` z pakietem (`application/octet-stream`, najwyżej [`MOST_PACKAGE_BYTES`] bajtów)
//!   otwiera go kluczem oferty i podaje klucz stanu strażnikowi tej samej generacji łącza. 200
//!   to `{"outcome": "accepted" | "already_held", "held": <base64 dowodu trzymania klucza>}`;
//!   409 `key_held` i 422 pozostałe odmowy niosą tekst `<kod>: <szczegół>`.
//! - `GET /info` daje `{"tee_platform", "protocol_version", "tls_public_key", "guard", "connector"}`;
//!   `guard` to `null` bez łącza ze strażnikiem albo `{"generation", "stage"}` (stan `null`, zanim
//!   strażnik go podał), bez powodu stanu (N2 przeglądu planu S4); `connector` to `null` w komórce bez
//!   łącznika albo jego stan ([`crate::connector::Info`]).
//!
//! Sondom `httpGet` kubeleta `serve` odpowiada osobno, na porcie sondy, zwykłym HTTP/1.1 bez TLS
//! ([`answer_probes`]):
//! - `GET /started` ([`STARTED_PATH`]), sonda startu kontenera komórki: 200 `ok`, gdy sieć poda jest
//!   zamknięta ([`crate::network`]), inaczej 503 z powodem ([`crate::network::NotClosed`]); port sondy odpowiada dopiero, gdy
//!   serwer TLS przyjmuje połączenia. Nie czeka na strażnika, bo kubelet uruchamia jego kontener
//!   dopiero po niej;
//! - `GET /guarded` ([`GUARDED_PATH`]), sonda startu kontenera strażnika: 200 `ok`, gdy `serve` ma
//!   łącze ze strażnikiem ([`crate::handover`]), inaczej 503 [`NOT_GUARDED`];
//! - `GET /ready` ([`READY_PATH`]): 200 `ok`, gdy strażnik tego najmu ma klucz stanu (H1 przeglądu
//!   planu S4), inaczej 503 `the cell is not ready: <powód>` z listy ([`NotReady`]);
//! - inne ścieżki 404, inne metody 405, nigdy 3xx (kubelet bierze 3xx za sukces).
//!
//! Rozmowy sondy nie zajmują miejsc [`MAX_CONNECTIONS`]: mają własny limit [`MAX_PROBES`],
//! [`MAX_PROBES_PER_SOURCE`] na źródło i [`PROBE_CONNECTION`] na całość. Połączenia z samego poda
//! ([`Source::Pod`]: najemca) port sondy zamyka od razu.
//!
//! Domena sekretów (`/quote` z `secrets` i `/secrets`) odmawia (403) źródłom z samego poda
//! ([`Source::Pod`]: najemca, M6). Ma własny limit tempa na każde źródło ([`Rates`]), więc ani
//! raporty najemcy, ani jeden obcy go nie wyczerpią. 503 w domenie sekretów mówi, że komórka teraz nie przyjmuje
//! (brak strażnika, jego stanu albo klucza oferty) albo, przy `/secrets` po otwarciu pakietu, że
//! wynik jest nieznany: nadawca rozstrzyga po `/info` i nowym raporcie.
//!
//! Błędy to krótki tekst (`text/plain`): 400, 403, 413 i 415 dla żądania, 429 ponad limit tempa
//! ([`crate::rate`]), 503, gdy nie ma raportu (szczegół idzie tylko do dziennika), 404 i 405.
//!
//! Każde połączenie niesie jedno żądanie (bez keep-alive) i ma [`Limits::connection`] na całość:
//! uzgodnienie TLS, żądanie z ciałem i odpowiedź. Połączenie, które sączy ciało, nie trzyma więc
//! miejsca z [`MAX_CONNECTIONS`] dłużej. Jedno źródło (sam pod liczy się jako jedno) ma najwyżej
//! [`crate::source::MAX_CONNECTIONS_PER_SOURCE`] połączeń naraz; kolejne zamyka od razu (M6).
//! Port sondy jest na adresach poda (kubelet łączy się z adresem poda), ale najemca nie zajmie
//! jego miejsc, bo jego połączenia port sondy zamyka, zanim cokolwiek przeczyta.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use aura_chain_sdk::cell::report_data::{nonce_data, secrets_data};
use aura_chain_sdk::secrets::MOST_PACKAGE_BYTES;
use mirrorboards_chain_sdk::envelope::Suite;

use crate::binding::{Binding, BindingError};
use crate::connector::{self, Connector};
use crate::guard_link::LinkFailure;
use crate::inbox::{Inbox, Unavailable};
use crate::link::{Deliver, FrameId, Outcome, RefusalCode};
use crate::network::Network;
use crate::rate::{Bucket, REPORT_BURST, REPORTS_PER_SECOND};
use crate::ready::NotReady;
use crate::report::Reporter;
use crate::secrets::{Package, Recipient};
use crate::source::{MAX_CONNECTIONS_PER_SOURCE, PodAddresses, Rates, Share, Shares, Source};

/// Wersja protokołu w `/info`: 7 od łącznika w `/info` i w pakiecie; 6 od najmu w `report_data`; 5 to `report_data` ze znacznikiem
/// rodzaju bez najmu (FW-279), a 4 sidecar Go, który niósł nonce bez zmian.
pub const PROTOCOL_VERSION: &str = "7";

/// Najdłuższe uzgadnianie TLS i najdłuższe czekanie na nagłówki żądania.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Najwięcej połączeń naraz; kolejne czekają na wolne miejsce.
pub const MAX_CONNECTIONS: usize = 64;

/// Największe ciało żądania: `/quote` ma około 110 bajtów.
pub const MAX_BODY: usize = 4096;

/// Najdłuższe całe połączenie: raport idzie w ułamku sekundy, a TDX przez QGS w kilka sekund.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Ścieżka sondy startu komórki (`ProbeStartedPath` w SDK Go).
pub const STARTED_PATH: &str = "/started";

/// Ścieżka sondy startu strażnika (`ProbeGuardedPath` w SDK Go).
pub const GUARDED_PATH: &str = "/guarded";

/// Ścieżka sondy startu łącznika (`ProbeConnectedPath` w SDK Go).
pub const CONNECTED_PATH: &str = "/connected";

/// Ścieżka sondy gotowości (`ProbeReadyPath` w SDK Go).
pub const READY_PATH: &str = "/ready";

/// Ciało 200 każdej sondy.
pub const PROBE_OK: &str = "ok";

/// Ciało 503 sondy startu strażnika: `serve` nie ma z nim łącza.
pub const NOT_GUARDED: &str = "the cell has no guard";

/// Ciało 503 sondy startu łącznika: `serve` nie ma z nim łącza.
pub const NOT_CONNECTED: &str = "the cell has no connector";

/// Przedrostek ciała 503 sondy gotowości; za nim idzie zdanie [`NotReady`].
pub const NOT_READY: &str = "the cell is not ready: ";

/// Najwięcej rozmów sondy naraz; kolejne `serve` zamyka od razu. Kubelet pyta jedną sondą
/// naraz z każdego rodzaju; zapas jest na inne źródła niż kubelet.
pub const MAX_PROBES: usize = 128;

/// Najwięcej rozmów sondy naraz z jednego źródła ([`Source::of_probe`], IPv6 po pełnym adresie):
/// kubelet to jedno źródło z trzema sondami, a jedno miejsce jest na sondę, która jeszcze kończy
/// rozmowę.
pub const MAX_PROBES_PER_SOURCE: usize = 4;

/// Najdłuższa rozmowa sondy: żądanie i odpowiedź; kubelet czeka najwyżej 2 s.
pub const PROBE_CONNECTION: Duration = Duration::from_secs(1);

/// Największy bufor żądania sondy (najmniejszy, jaki hyper przyjmuje).
pub const PROBE_BUFFER: usize = 8192;

/// Limity serwera: [`Limits::CELL`] w komórce, krótsze w testach.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Najdłuższe całe połączenie.
    pub connection: Duration,
    /// Raporty na sekundę.
    pub reports_per_second: u32,
    /// Najwięcej raportów naraz.
    pub report_burst: u32,
    /// Czy domena sekretów przyjmuje źródła z samego poda: `false` w komórce, `true` tylko
    /// w testach, które mówią z pętli zwrotnej.
    pub pod_secrets: bool,
    /// Czy port sondy przyjmuje źródła z samego poda: `false` w komórce, `true` tylko w testach,
    /// które pytają z pętli zwrotnej (w buildzie testów `AURA_CELL_POD_PROBES`,
    /// [`crate::config::pod_probes`]).
    pub pod_probes: bool,
}

impl Limits {
    /// Limity komórki.
    pub const CELL: Limits = Limits {
        connection: CONNECTION_TIMEOUT,
        reports_per_second: REPORTS_PER_SECOND,
        report_burst: REPORT_BURST,
        pod_secrets: false,
        pod_probes: false,
    };
}

/// Gniazdo komórki na `port` w środowisku tokio: [`bind`] bez blokowania.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    let socket = bind(port)?;
    socket.set_nonblocking(true)?;

    TcpListener::from_std(socket.into())
}

/// Port, na którym gniazdo `socket` jest związane: przy porcie `0` ten, który dał system.
pub fn bound_port(socket: impl std::os::fd::AsFd) -> io::Result<u16> {
    socket2::SockRef::from(&socket)
        .local_addr()?
        .as_socket()
        .map(|address| address.port())
        .ok_or_else(|| io::Error::other("the socket of the cell is not TCP"))
}

/// Gniazdo, które część robocza dostaje od nadzorcy ([`crate::supervisor`]) jako stdin, w środowisku
/// tokio. Część robocza nigdy nie wiąże portu sama: deskryptor musi być gniazdem TCP, które już
/// nasłuchuje na `port`, inaczej to błąd.
pub fn inherited(socket: std::os::fd::OwnedFd, port: u16) -> io::Result<TcpListener> {
    let socket = socket2::Socket::from(socket);
    let refuse = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);

    if socket.r#type()? != socket2::Type::STREAM {
        return Err(refuse("the inherited socket is not a stream".to_owned()));
    }
    let address = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| refuse("the inherited socket is not TCP".to_owned()))?;
    if address.port() != port {
        return Err(refuse(format!(
            "the inherited socket is on the port {}, not {port}",
            address.port()
        )));
    }
    // Apple nie zna SO_ACCEPTCONN; komórka biegnie tylko na Linuksie.
    #[cfg(target_os = "linux")]
    if !rustix::net::sockopt::socket_acceptconn(&socket)? {
        return Err(refuse("the inherited socket does not listen".to_owned()));
    }

    socket.set_nonblocking(true)?;

    TcpListener::from_std(socket.into())
}

/// Gniazdo komórki na `port` wszystkich adresów IPv6 i IPv4 naraz (dual-stack, `IPV6_V6ONLY`
/// wyłączone), jak sidecar Go na `:8790`: proxy API servera łączy się z adresem poda tej rodziny,
/// która jest w klastrze główna. Gość bez IPv6 dostaje gniazdo samego IPv4, ale tylko gość bez
/// IPv6: port zajęty choćby w jednej rodzinie (najemca, który dzieli sieć poda, wziął go pierwszy)
/// to błąd, nie gniazdo jednej rodziny obok cudzego. Gniazdo nasłuchuje i blokuje; nigdy nie ma
/// `SO_REUSEPORT`, więc nikt nie zwiąże portu obok niego.
pub fn bind(port: u16) -> io::Result<socket2::Socket> {
    bind_with(port, 1024)
}

/// Gniazdo sondy na `port`, jak [`bind`] (dual-stack, bez `SO_REUSEPORT`): kubelet łączy się
/// z adresem poda ze `status.podIP`. Kolejka 16: kubelet ma trzy sondy.
pub fn bind_probe(port: u16) -> io::Result<socket2::Socket> {
    bind_with(port, 16)
}

/// [`bind`] z kolejką `backlog`.
fn bind_with(port: u16, backlog: i32) -> io::Result<socket2::Socket> {
    let socket = match dual_stack(port) {
        Ok(socket) => socket,
        Err(error) if !no_ipv6(&error) => return Err(error),
        Err(error) => {
            tracing::warn!(%error, "no IPv6, IPv4 alone");
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
            socket.set_reuse_address(true)?;
            socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
            socket
        }
    };

    socket.listen(backlog)?;

    Ok(socket)
}

/// Gniazdo sondy na `port` w środowisku tokio: [`bind_probe`] bez blokowania.
pub fn listen_probe(port: u16) -> io::Result<TcpListener> {
    let socket = bind_probe(port)?;
    socket.set_nonblocking(true)?;

    TcpListener::from_std(socket.into())
}

/// Czy błąd gniazda IPv6 znaczy, że gość nie ma IPv6: jądro bez rodziny IPv6 albo z wyłączonym
/// adresem `::`.
fn no_ipv6(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrNotAvailable
        || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

fn dual_stack(port: u16) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;

    Ok(socket)
}

/// Komórka: źródło raportu, klucz TLS i skrzynka sekretów.
#[derive(Debug)]
pub struct Cell {
    pub reporter: Reporter,
    pub binding: Binding,
    /// Adresat pakietów (jego najem wiąże każdy raport), łącze ze strażnikiem i klucze ofert.
    pub inbox: Arc<Inbox>,
    /// Klucze łącznika, gdy komórka go ma.
    pub connector: Option<Arc<Connector>>,
    /// Czy sieć poda jest już zamknięta: przed tym komórka nie mówi, że wystartowała.
    pub network: Network,
    /// Adresy interfejsów poda: połączenie z nich to sam pod ([`Source`]).
    pub pod: PodAddresses,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuoteRequest {
    nonce: String,
    #[serde(default)]
    bind_tls: bool,
    #[serde(default)]
    secrets: bool,
}

#[derive(Serialize)]
struct QuoteResponse<'a> {
    report: String,
    /// Zawsze pusty: łańcuch certyfikatów platformy pobiera weryfikujący.
    cert_chain: &'a str,
    tee_platform: &'a str,
    auxblob: String,
    tls_bound: bool,
    /// Klucz oferty w base64; tylko w domenie sekretów.
    #[serde(skip_serializing_if = "Option::is_none")]
    hpke_key: Option<String>,
    /// Sekundy życia klucza oferty; tylko w domenie sekretów.
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<u64>,
}

#[derive(Serialize)]
struct InfoResponse<'a> {
    tee_platform: &'a str,
    protocol_version: &'a str,
    tls_public_key: String,
    guard: Option<GuardInfo>,
    connector: Option<connector::Info>,
}

#[derive(Serialize)]
struct GuardInfo {
    generation: u64,
    stage: Option<&'static str>,
}

#[derive(Serialize)]
struct SecretsResponse {
    outcome: &'static str,
    held: String,
}

/// Zasady połączeń: limity tempa raportów bez sekretów i osobno domeny sekretów oraz to, czy
/// domena sekretów przyjmuje sam pod.
struct Rules {
    reports: Bucket,
    secrets: Rates,
    pod_secrets: bool,
}

/// Obsługuje połączenia z `listener` w granicach `limits` i sondy z `probe` ([`answer_probes`]),
/// aż skończy się `shutdown`. Sondom odpowiada dopiero, gdy serwer TLS jest gotowy przyjmować
/// połączenia: `ok` na `started` dowodzi, że TLS `serve` wstał.
pub async fn serve(
    listener: TcpListener,
    probe: TcpListener,
    cell: Arc<Cell>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BindingError> {
    let acceptor = TlsAcceptor::from(Arc::new(cell.binding.server_config()?));
    let _probes = Aborting(tokio::spawn(answer_probes(
        probe,
        Arc::clone(&cell),
        ProbeSeats::new(limits.pod_probes),
    )));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let shares = Arc::new(Shares::new(MAX_CONNECTIONS_PER_SOURCE));
    let now = Instant::now();
    let rules = Arc::new(Rules {
        reports: Bucket::new(limits.reports_per_second, limits.report_burst, now),
        secrets: Rates::new(limits.reports_per_second, limits.report_burst),
        pod_secrets: limits.pod_secrets,
    });
    tokio::pin!(shutdown);

    loop {
        let slot = tokio::select! {
            () = &mut shutdown => return Ok(()),
            slot = Arc::clone(&slots).acquire_owned() => slot.expect("the semaphore is never closed"),
        };

        let (stream, peer) = tokio::select! {
            () = &mut shutdown => return Ok(()),
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Np. brak deskryptorów: chwila przerwy zamiast pętli błędów.
                    tracing::warn!(%error, "accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };

        let source = match stream.local_addr() {
            Ok(local) => Source::of(peer, local, &cell.pod),
            Err(error) => {
                tracing::debug!(%peer, %error, "the local address of a connection");
                continue;
            }
        };
        let Some(share) = shares.take(source) else {
            tracing::debug!(%peer, "too many connections from one source");
            continue;
        };

        let acceptor = acceptor.clone();
        let cell = Arc::clone(&cell);
        let rules = Arc::clone(&rules);
        tokio::spawn(async move {
            let _slot = slot;
            let _share = share;
            let connection = connect(acceptor, stream, source, cell, rules);
            match tokio::time::timeout(limits.connection, connection).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%peer, %error, "connection"),
                Err(_) => tracing::debug!(%peer, "the connection timed out"),
            }
        });
    }
}

/// Zadanie, które kończy się razem z właścicielem.
struct Aborting(tokio::task::JoinHandle<()>);

impl Drop for Aborting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Odpowiada sondom kubeleta na `probe` ([`probe_response`]). Połączenie z samego poda ([`Source::Pod`]:
/// najemca, pętla zwrotna, adres łącza lokalnego) zamyka od razu: kubelet łączy się z adresu węzła
/// na adres poda. Gdyby jakiś CNI wysyłał ruch kubeleta z adresu łącza lokalnego, komórka byłaby
/// zawsze niegotowa: to bezpieczna porażka, którą widać od razu. Poza tym najwyżej
/// [`MAX_PROBES`] rozmów naraz i [`MAX_PROBES_PER_SOURCE`] z jednego źródła (kolejne zamyka od
/// razu), każda najwyżej [`PROBE_CONNECTION`].
pub async fn answer_probes(probe: TcpListener, cell: Arc<Cell>, seats: ProbeSeats) {
    loop {
        let (stream, peer) = match probe.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "accept a probe");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = match stream.local_addr() {
            Ok(local) => Source::of_probe(peer, local, &cell.pod),
            Err(error) => {
                tracing::debug!(%peer, %error, "the local address of a probe");
                continue;
            }
        };
        let seat = match seats.take(source) {
            Ok(seat) => seat,
            Err(refusal) => {
                tracing::debug!(%peer, refusal, "a probe closed at once");
                continue;
            }
        };
        let cell = Arc::clone(&cell);
        tokio::spawn(async move {
            let _seat = seat;
            let service = service_fn(move |request| {
                std::future::ready(Ok::<_, Infallible>(probe_response(&cell, &request)))
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(PROBE_CONNECTION)
                .keep_alive(false)
                .max_buf_size(PROBE_BUFFER)
                .serve_connection(TokioIo::new(stream), service);
            match tokio::time::timeout(PROBE_CONNECTION, connection).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%peer, %error, "a probe"),
                Err(_) => tracing::debug!(%peer, "a probe timed out"),
            }
        });
    }
}

/// Miejsca rozmów sondy: źródło z samego poda nie dostaje żadnego (chyba że `pod`, tylko
/// w testach), jedno źródło najwyżej [`MAX_PROBES_PER_SOURCE`], wszystkie razem [`MAX_PROBES`].
#[derive(Debug)]
pub struct ProbeSeats {
    pod: bool,
    slots: Arc<Semaphore>,
    shares: Arc<Shares>,
}

/// Miejsce jednej rozmowy sondy; zwalnia się z jej końcem.
#[derive(Debug)]
pub struct ProbeSeat {
    _slot: tokio::sync::OwnedSemaphorePermit,
    _share: Share,
}

impl ProbeSeats {
    /// Miejsca portu sondy; `pod` przyjmuje sam pod (tylko testy z pętli zwrotnej).
    pub fn new(pod: bool) -> ProbeSeats {
        ProbeSeats {
            pod,
            slots: Arc::new(Semaphore::new(MAX_PROBES)),
            shares: Arc::new(Shares::new(MAX_PROBES_PER_SOURCE)),
        }
    }

    /// Miejsce dla rozmowy ze źródła `source` albo powód odmowy (do dziennika).
    pub fn take(&self, source: Source) -> Result<ProbeSeat, &'static str> {
        if source == Source::Pod && !self.pod {
            return Err("a probe from the pod");
        }
        let share = self
            .shares
            .take(source)
            .ok_or("too many probes from one source")?;
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| "too many probes")?;
        Ok(ProbeSeat {
            _slot: slot,
            _share: share,
        })
    }
}

/// Odpowiedź na żądanie sondy: [`STARTED_PATH`], [`GUARDED_PATH`], [`CONNECTED_PATH`] i [`READY_PATH`] tylko `GET`, ciała żądania nie
/// czyta. 200 [`PROBE_OK`], 503 ze zdaniem z listy, 404 albo 405; nigdy 3xx.
fn probe_response<B>(cell: &Cell, request: &Request<B>) -> Response<Full<Bytes>> {
    match (request.uri().path(), request.method()) {
        (STARTED_PATH, &Method::GET) => match cell.network.closed() {
            Ok(()) => text(StatusCode::OK, PROBE_OK),
            Err(why) => respond(
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain; charset=utf-8",
                Bytes::from(why.to_string()),
            ),
        },
        (GUARDED_PATH, &Method::GET) => match cell.inbox.link.state().borrow().is_some() {
            true => text(StatusCode::OK, PROBE_OK),
            false => text(StatusCode::SERVICE_UNAVAILABLE, NOT_GUARDED),
        },
        (CONNECTED_PATH, &Method::GET) => {
            let connector = cell.connector.as_ref();
            match connector.is_some_and(|connector| connector.connected()) {
                true => text(StatusCode::OK, PROBE_OK),
                false => text(StatusCode::SERVICE_UNAVAILABLE, NOT_CONNECTED),
            }
        }
        (READY_PATH, &Method::GET) => match cell.inbox.readiness() {
            Ok(()) => text(StatusCode::OK, PROBE_OK),
            Err(why) => respond(
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain; charset=utf-8",
                Bytes::from(format!("{NOT_READY}{why}")),
            ),
        },
        (STARTED_PATH | GUARDED_PATH | CONNECTED_PATH | READY_PATH, _) => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    }
}

/// Jedno połączenie: uzgodnienie TLS najwyżej [`HANDSHAKE_TIMEOUT`], potem jedno żądanie.
async fn connect(
    acceptor: TlsAcceptor,
    stream: tokio::net::TcpStream,
    source: Source,
    cell: Arc<Cell>,
    rules: Arc<Rules>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| "the TLS handshake timed out")??;

    let service =
        service_fn(move |request| handle(Arc::clone(&cell), Arc::clone(&rules), source, request));
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(tls), service)
        .await?;

    Ok(())
}

async fn handle(
    cell: Arc<Cell>,
    rules: Arc<Rules>,
    source: Source,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = match (request.uri().path(), request.method()) {
        ("/quote", &Method::POST) => quote(&cell, &rules, source, request).await,
        ("/secrets", &Method::POST) => secrets(&cell, &rules, source, request).await,
        ("/info", &Method::GET) => info(&cell),
        ("/quote" | "/secrets" | "/info", _) => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    };

    Ok(response)
}

/// Ciało żądania najwyżej `limit` bajtów albo odpowiedź z błędem.
async fn body(
    request: Request<Incoming>,
    limit: usize,
    too_large: &'static str,
) -> Result<Bytes, Response<Full<Bytes>>> {
    match Limited::new(request.into_body(), limit).collect().await {
        Ok(body) => Ok(body.to_bytes()),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => {
            Err(text(StatusCode::PAYLOAD_TOO_LARGE, too_large))
        }
        Err(_) => Err(text(StatusCode::BAD_REQUEST, "the request body broke off")),
    }
}

/// Odmowa domeny sekretów dla źródeł z samego poda (najemca).
fn from_the_pod(rules: &Rules, source: Source) -> Option<Response<Full<Bytes>>> {
    (source == Source::Pod && !rules.pod_secrets).then(|| {
        text(
            StatusCode::FORBIDDEN,
            "the secrets domain is not for the pod itself",
        )
    })
}

/// 429 ponad limit tempa.
fn too_many(message: &'static str) -> Response<Full<Bytes>> {
    let mut response = text(StatusCode::TOO_MANY_REQUESTS, message);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
    response
}

/// 503, gdy komórka teraz nie przyjmuje sekretów: zdanie powodu z jednego zbioru ([`NotReady`]).
fn unavailable(why: Unavailable) -> Response<Full<Bytes>> {
    not_ready(why.into())
}

/// 503 z całym zdaniem powodu.
fn not_ready(why: NotReady) -> Response<Full<Bytes>> {
    respond(
        StatusCode::SERVICE_UNAVAILABLE,
        "text/plain; charset=utf-8",
        Bytes::from(why.to_string()),
    )
}

async fn quote(
    cell: &Arc<Cell>,
    rules: &Rules,
    source: Source,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let body = match body(request, MAX_BODY, "the request is larger than 4096 bytes").await {
        Ok(body) => body,
        Err(response) => return response,
    };

    let Ok(request) = serde_json::from_slice::<QuoteRequest>(&body) else {
        return text(
            StatusCode::BAD_REQUEST,
            "the request is not {\"nonce\", \"bind_tls\", \"secrets\"} in JSON",
        );
    };

    let Ok(nonce) = STANDARD.decode(&request.nonce) else {
        return text(StatusCode::BAD_REQUEST, "the nonce is not base64");
    };

    let Ok(nonce) = <[u8; 64]>::try_from(nonce.as_slice()) else {
        return text(StatusCode::BAD_REQUEST, "the nonce is not 64 bytes");
    };

    let (report_data, offer) = match (request.bind_tls, request.secrets) {
        (true, true) => {
            return text(
                StatusCode::BAD_REQUEST,
                "a report binds the TLS key or secrets, not both",
            );
        }
        (true, false) => (
            cell.binding.bound(&cell.inbox.recipient.lease, &nonce),
            None,
        ),
        (false, false) => (nonce_data(&cell.inbox.recipient.lease, &nonce), None),
        (false, true) => {
            if let Some(refusal) = from_the_pod(rules, source) {
                return refusal;
            }
            if !rules.secrets.take(source, Instant::now()) {
                return too_many("too many reports");
            }
            let (generation, _) = match cell.inbox.ready() {
                Ok(ready) => ready,
                Err(why) => return unavailable(why),
            };
            let (key, left) = match cell.inbox.offers.for_quote(generation, Instant::now()) {
                Ok(offer) => offer,
                Err(error) => {
                    tracing::error!(%error, "no offer key");
                    return text(StatusCode::SERVICE_UNAVAILABLE, "no offer key");
                }
            };
            let Recipient { lease, service, .. } = &cell.inbox.recipient;
            let report_data = secrets_data(lease, service, Suite::One, &key, &nonce);
            (report_data, Some((key, left)))
        }
    };

    if offer.is_none() && !rules.reports.take(Instant::now()) {
        return too_many("too many reports");
    }

    let worker = Arc::clone(cell);
    let evidence =
        match tokio::task::spawn_blocking(move || worker.reporter.quote(&report_data)).await {
            Ok(Ok(evidence)) => evidence,
            Ok(Err(error)) => {
                tracing::error!(%error, "no attestation report");
                return text(StatusCode::SERVICE_UNAVAILABLE, "no attestation report");
            }
            Err(error) => {
                tracing::error!(%error, "the report task");
                return text(StatusCode::SERVICE_UNAVAILABLE, "no attestation report");
            }
        };

    json(&QuoteResponse {
        report: STANDARD.encode(&evidence.report),
        cert_chain: "",
        tee_platform: cell.reporter.platform().name(),
        auxblob: STANDARD.encode(&evidence.auxblob),
        tls_bound: request.bind_tls,
        hpke_key: offer.map(|(key, _)| STANDARD.encode(key)),
        expires_in: offer.map(|(_, left)| left.as_secs()),
    })
}

async fn secrets(
    cell: &Arc<Cell>,
    rules: &Rules,
    source: Source,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if let Some(refusal) = from_the_pod(rules, source) {
        return refusal;
    }
    if request.headers().get(header::CONTENT_TYPE)
        != Some(&header::HeaderValue::from_static(
            "application/octet-stream",
        ))
    {
        return text(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "a package is application/octet-stream",
        );
    }
    let package = match body(
        request,
        MOST_PACKAGE_BYTES,
        "the package is larger than 49152 bytes",
    )
    .await
    {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !rules.secrets.take(source, Instant::now()) {
        return too_many("too many deliveries");
    }

    let (generation, _) = match cell.inbox.ready() {
        Ok(ready) => ready,
        Err(why) => return unavailable(why),
    };
    let recipient = cell.inbox.recipient.clone();
    let (opened, hpke) =
        match cell
            .inbox
            .offers
            .open(generation, &package, &recipient, Instant::now())
        {
            Ok(opened) => opened,
            Err(refusal) => {
                tracing::info!(%refusal, "a package refused");
                return refused(StatusCode::UNPROCESSABLE_ENTITY, refusal.name(), "");
            }
        };

    // Zła część łącznika to odmowa całej dostawy, zanim strażnik dostanie klucz.
    let part = match (&cell.connector, &opened.connector) {
        (None, None) => None,
        (Some(connector), Some(secret)) => match connector.part(secret, opened.issued_at) {
            Ok(part) => Some((connector, part)),
            Err(why) => return wrong_secrets(&why.to_string()),
        },
        _ => return wrong_secrets("the keys of a connector and a connector come together"),
    };

    let Recipient {
        lease,
        service,
        epoch,
        config_hash,
        sender,
    } = recipient;
    let deliver = Deliver {
        id: FrameId([0; 16]),
        key: opened.key,
        epoch,
        issued_at: opened.issued_at,
        min_height: opened.min_height,
        config_hash,
        sender,
        hpke,
        checkpoint: opened.checkpoint,
        service,
        lease,
    };
    let outcome = cell.inbox.link.deliver(generation, deliver).await;
    // Strażnik widział pakiet i go nie odrzucił. `key_held` też się liczy: strażnik ma już klucz stanu,
    // a klucze łącznika odświeżają się i wtedy (FW-333).
    if let Some((connector, part)) = part
        && matches!(
            outcome,
            Ok(Outcome::Accepted { .. }
                | Outcome::AlreadyHeld { .. }
                | Outcome::Refused {
                    code: RefusalCode::KeyHeld,
                    ..
                })
        )
    {
        connector.keep(part);
    }
    match outcome {
        Ok(Outcome::Accepted { held }) => {
            tracing::info!(generation, "the guard took a state key");
            json(&SecretsResponse {
                outcome: "accepted",
                held: STANDARD.encode(held),
            })
        }
        Ok(Outcome::AlreadyHeld { held }) => json(&SecretsResponse {
            outcome: "already_held",
            held: STANDARD.encode(held),
        }),
        Ok(Outcome::Refused { code, text }) => {
            tracing::info!(code = code.name(), %text, "the guard refused a state key");
            let status = match code {
                RefusalCode::KeyHeld => StatusCode::CONFLICT,
                RefusalCode::IssuedLater | RefusalCode::NotForThisGuard => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
            };
            refused(status, code.name(), &text)
        }
        Err(LinkFailure::NoGuard) => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "no guard took the package; ask for a new report",
        ),
        Err(LinkFailure::Unknown) => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "the outcome is unknown; read /info and ask for a new report",
        ),
    }
}

fn info(cell: &Cell) -> Response<Full<Bytes>> {
    let guard = cell
        .inbox
        .link
        .state()
        .borrow()
        .as_ref()
        .map(|linked| GuardInfo {
            generation: linked.generation,
            stage: linked.ready.as_ref().map(|ready| ready.stage.name()),
        });

    json(&InfoResponse {
        tee_platform: cell.reporter.platform().name(),
        protocol_version: PROTOCOL_VERSION,
        tls_public_key: STANDARD.encode(cell.binding.spki()),
        guard,
        connector: cell.connector.as_ref().map(|connector| connector.info()),
    })
}

/// Odmowa pakietu, którego sekrety nie są sekretami tej komórki; szczegół nie niesie ich treści.
fn wrong_secrets(detail: &str) -> Response<Full<Bytes>> {
    let code = Package::WrongSecrets.name();
    tracing::info!(code, detail, "a package refused");
    refused(StatusCode::UNPROCESSABLE_ENTITY, code, detail)
}

/// Nazwana odmowa: `<kod>` albo `<kod>: <szczegół>`.
fn refused(status: StatusCode, code: &'static str, detail: &str) -> Response<Full<Bytes>> {
    let message = if detail.is_empty() {
        code.to_owned()
    } else {
        format!("{code}: {detail}")
    };

    respond(status, "text/plain; charset=utf-8", Bytes::from(message))
}

fn json(value: &impl Serialize) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).expect("the responses serialize");

    respond(StatusCode::OK, "application/json", Bytes::from(body))
}

fn text(status: StatusCode, message: &'static str) -> Response<Full<Bytes>> {
    respond(
        status,
        "text/plain; charset=utf-8",
        Bytes::from_static(message.as_bytes()),
    )
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Port sondy: sam pod nie dostaje miejsca, jedno źródło najwyżej [`MAX_PROBES_PER_SOURCE`],
    /// wszystkie razem [`MAX_PROBES`]; miejsca wracają z końcem rozmowy.
    #[test]
    fn the_probe_port_seats_few_and_never_the_pod() {
        let seats = ProbeSeats::new(false);
        assert_eq!(seats.take(Source::Pod).unwrap_err(), "a probe from the pod");

        let source = |n: u8| Source::V4(Ipv4Addr::new(10, 0, 0, n));
        let first: Vec<ProbeSeat> = (0..MAX_PROBES_PER_SOURCE)
            .map(|_| seats.take(source(1)).unwrap())
            .collect();
        assert_eq!(
            seats.take(source(1)).unwrap_err(),
            "too many probes from one source"
        );
        // Wszystkie razem 128: 32 źródła po 4 miejsca, w tym pierwsze.
        let mut held = first;
        for n in 2..=32 {
            for _ in 0..MAX_PROBES_PER_SOURCE {
                held.push(seats.take(source(n)).unwrap());
            }
        }
        assert_eq!(held.len(), 128);
        assert_eq!(seats.take(source(200)).unwrap_err(), "too many probes");
        drop(held);
        assert!(seats.take(source(1)).is_ok(), "the seats come back");

        // W testach z pętli zwrotnej sam pod dostaje miejsce, w tych samych granicach.
        let seats = ProbeSeats::new(true);
        let pod: Vec<ProbeSeat> = (0..MAX_PROBES_PER_SOURCE)
            .map(|_| seats.take(Source::Pod).unwrap())
            .collect();
        assert!(seats.take(Source::Pod).is_err());
        drop(pod);
    }

    #[test]
    fn only_a_guest_without_ipv6_falls_back_to_ipv4() {
        for (errno, alone) in [
            (libc::EAFNOSUPPORT, true),
            (libc::EADDRNOTAVAIL, true),
            (libc::EADDRINUSE, false),
            (libc::EACCES, false),
        ] {
            assert_eq!(
                no_ipv6(&io::Error::from_raw_os_error(errno)),
                alone,
                "{errno}"
            );
        }
    }
}
