//! Serwer HTTPS komórki (tylko Linux): HTTP/1.1 przez TLS z kluczem [`Binding`].
//!
//! - `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>,
//!   "secrets": <bool, domyślnie false>}` daje `{"report", "cert_chain", "tee_platform",
//!   "auxblob", "tls_bound"}`; `report_data` raportu to [`crate::binding::nonce_data`] najmu
//!   komórki i nonce albo, z `bind_tls`, [`crate::binding::tls_data`] najmu, klucza i nonce
//!   (FW-279). Z `secrets` (domena sekretów, FW-304) `report_data` to
//!   [`crate::binding::secrets_data`] najmu, usługi strażnika, zestawu [`HPKE_SUITE`], klucza
//!   oferty i nonce, a odpowiedź niesie jeszcze `"hpke_key"` (base64) i `"expires_in"` (sekundy
//!   życia klucza). `bind_tls` i `secrets` razem to 400. Nieznane pola to 400. Odpowiedź nie niesie
//!   najmu: klient bierze go z własnego zapytania albo z łańcucha.
//! - `POST /secrets` z pakietem (`application/octet-stream`, najwyżej [`MAX_PACKAGE`] bajtów)
//!   otwiera go kluczem oferty i podaje klucz stanu strażnikowi tej samej generacji łącza. 200
//!   to `{"outcome": "accepted" | "already_held", "held": <base64 dowodu trzymania klucza>}`;
//!   409 `key_held` i 422 pozostałe odmowy niosą tekst `<kod>: <szczegół>`.
//! - `GET /info` daje `{"tee_platform", "protocol_version", "tls_public_key", "guard"}`;
//!   `guard` to `null` bez łącza ze strażnikiem albo `{"generation", "stage"}` (stan `null`, zanim
//!   strażnik go podał), bez powodu stanu (N2 przeglądu planu S4).
//! - `GET /healthz` daje `ok`: `serve` odpowiada (sonda startu).
//! - `GET /readyz` daje `ok`, gdy strażnik tego najmu ma klucz stanu (H1 przeglądu planu S4),
//!   inaczej 503 (sonda gotowości).
//!
//! Domena sekretów (`/quote` z `secrets` i `/secrets`) odmawia (403) źródłom z samego poda: z pętli
//! zwrotnej i z adresu, na który przyszło połączenie (najemca, M6). Ma własny limit tempa, więc
//! raporty najemcy jej nie wyczerpią. 503 w domenie sekretów mówi, że komórka teraz nie przyjmuje
//! (brak strażnika, jego stanu albo klucza oferty) albo, przy `/secrets` po otwarciu pakietu, że
//! wynik jest nieznany: nadawca rozstrzyga po `/info` i nowym raporcie.
//!
//! Błędy to krótki tekst (`text/plain`): 400, 403, 413 i 415 dla żądania, 429 ponad limit tempa
//! ([`crate::rate`]), 503, gdy nie ma raportu (szczegół idzie tylko do dziennika), 404 i 405.
//!
//! Każde połączenie niesie jedno żądanie (bez keep-alive) i ma [`Limits::connection`] na całość:
//! uzgodnienie TLS, żądanie z ciałem i odpowiedź. Połączenie, które sączy ciało, nie trzyma więc
//! miejsca z [`MAX_CONNECTIONS`] dłużej. Jedno źródło (sam pod liczy się jako jedno) ma najwyżej
//! [`MAX_CONNECTIONS_PER_SOURCE`] połączeń naraz; kolejne zamyka od razu (M6).

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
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

use crate::binding::{Binding, BindingError, nonce_data, secrets_data};
use crate::guard_link::LinkFailure;
use crate::inbox::{Inbox, Unavailable};
use crate::lease::Lease;
use crate::link::{Deliver, FrameId, Outcome, RefusalCode};
use crate::rate::{Bucket, REPORT_BURST, REPORTS_PER_SECOND};
use crate::report::Reporter;
use crate::secrets::{HPKE_SUITE, MAX_PACKAGE, Recipient};

/// Wersja protokołu w `/info`: 6 od najmu w `report_data`; 5 to `report_data` ze znacznikiem
/// rodzaju bez najmu (FW-279), a 4 sidecar Go, który niósł nonce bez zmian.
pub const PROTOCOL_VERSION: &str = "6";

/// Najdłuższe uzgadnianie TLS i najdłuższe czekanie na nagłówki żądania.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Najwięcej połączeń naraz; kolejne czekają na wolne miejsce.
pub const MAX_CONNECTIONS: usize = 64;

/// Najwięcej połączeń naraz z jednego źródła; sam pod (pętla zwrotna i adres poda) to jedno źródło.
pub const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

/// Największe ciało żądania: `/quote` ma około 110 bajtów.
pub const MAX_BODY: usize = 4096;

/// Najdłuższe całe połączenie: raport idzie w ułamku sekundy, a TDX przez QGS w kilka sekund.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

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
}

impl Limits {
    /// Limity komórki.
    pub const CELL: Limits = Limits {
        connection: CONNECTION_TIMEOUT,
        reports_per_second: REPORTS_PER_SECOND,
        report_burst: REPORT_BURST,
        pod_secrets: false,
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

    socket.listen(1024)?;

    Ok(socket)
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
    /// Najem komórki z `AURA_CELL_LEASE`, który wiąże każdy raport.
    pub lease: Lease,
    /// Łącze ze strażnikiem i klucze ofert.
    pub inbox: Arc<Inbox>,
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

/// Źródło połączenia: sam pod (pętla zwrotna albo adres, na który przyszło) albo inny adres.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Source {
    Pod,
    Peer(IpAddr),
}

impl Source {
    fn of(peer: SocketAddr, local: SocketAddr) -> Source {
        let peer = peer.ip().to_canonical();
        if peer.is_loopback() || peer == local.ip().to_canonical() {
            Source::Pod
        } else {
            Source::Peer(peer)
        }
    }
}

/// Liczniki połączeń na źródło.
#[derive(Debug, Default)]
struct Sources(Mutex<HashMap<Source, usize>>);

/// Miejsce źródła; zwalnia się z końcem połączenia.
struct SourceSlot {
    sources: Arc<Sources>,
    source: Source,
}

impl Sources {
    fn take(self: &Arc<Self>, source: Source) -> Option<SourceSlot> {
        let mut counts = self.0.lock().expect("the sources lock is not poisoned");
        let count = counts.entry(source).or_default();
        if *count >= MAX_CONNECTIONS_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(SourceSlot {
            sources: Arc::clone(self),
            source,
        })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut counts = self
            .sources
            .0
            .lock()
            .expect("the sources lock is not poisoned");
        if let Some(count) = counts.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// Zasady połączeń: limity tempa raportów bez sekretów i osobno domeny sekretów oraz to, czy
/// domena sekretów przyjmuje sam pod.
struct Rules {
    reports: Bucket,
    secrets: Bucket,
    pod_secrets: bool,
}

/// Obsługuje połączenia z `listener` w granicach `limits`, aż skończy się `shutdown`.
pub async fn serve(
    listener: TcpListener,
    cell: Arc<Cell>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BindingError> {
    let acceptor = TlsAcceptor::from(Arc::new(cell.binding.server_config()?));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let sources = Arc::new(Sources::default());
    let now = Instant::now();
    let rules = Arc::new(Rules {
        reports: Bucket::new(limits.reports_per_second, limits.report_burst, now),
        secrets: Bucket::new(limits.reports_per_second, limits.report_burst, now),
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
            Ok(local) => Source::of(peer, local),
            Err(error) => {
                tracing::debug!(%peer, %error, "the local address of a connection");
                continue;
            }
        };
        let Some(source_slot) = sources.take(source) else {
            tracing::debug!(%peer, "too many connections from one source");
            continue;
        };

        let acceptor = acceptor.clone();
        let cell = Arc::clone(&cell);
        let rules = Arc::clone(&rules);
        tokio::spawn(async move {
            let _slot = slot;
            let _source_slot = source_slot;
            let connection = connect(acceptor, stream, source, cell, rules);
            match tokio::time::timeout(limits.connection, connection).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%peer, %error, "connection"),
                Err(_) => tracing::debug!(%peer, "the connection timed out"),
            }
        });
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
        ("/healthz", &Method::GET) => text(StatusCode::OK, "ok"),
        ("/readyz", &Method::GET) => readyz(&cell),
        ("/quote" | "/secrets" | "/info" | "/healthz" | "/readyz", _) => {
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

/// 503, gdy komórka teraz nie przyjmuje sekretów.
fn unavailable(why: Unavailable) -> Response<Full<Bytes>> {
    text(
        StatusCode::SERVICE_UNAVAILABLE,
        match why {
            Unavailable::NoGuard => "no guard",
            Unavailable::NoState => "the guard has not told its state",
            Unavailable::OtherLease => "the guard is of another lease",
        },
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
        (true, false) => (cell.binding.bound(&cell.lease, &nonce), None),
        (false, false) => (nonce_data(&cell.lease, &nonce), None),
        (false, true) => {
            if let Some(refusal) = from_the_pod(rules, source) {
                return refusal;
            }
            if !rules.secrets.take(Instant::now()) {
                return too_many("too many reports");
            }
            let (generation, ready) = match cell.inbox.ready(&cell.lease) {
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
            let report_data = secrets_data(&cell.lease, &ready.service, HPKE_SUITE, &key, &nonce);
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
        MAX_PACKAGE,
        "the package is larger than 4096 bytes",
    )
    .await
    {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !rules.secrets.take(Instant::now()) {
        return too_many("too many deliveries");
    }

    let (generation, ready) = match cell.inbox.ready(&cell.lease) {
        Ok(ready) => ready,
        Err(why) => return unavailable(why),
    };
    let recipient = Recipient::of(&ready);
    let (opened, hpke) =
        match cell
            .inbox
            .offers
            .open(generation, &package, &recipient, Instant::now())
        {
            Ok(opened) => opened,
            Err(refusal) => {
                tracing::info!(%refusal, "a package refused");
                return refused(StatusCode::UNPROCESSABLE_ENTITY, refusal.0, "");
            }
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
        service,
        lease,
    };
    match cell.inbox.link.deliver(generation, deliver).await {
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
    })
}

/// Gotowość: strażnik tego najmu ma klucz stanu (H1 przeglądu planu S4).
fn readyz(cell: &Cell) -> Response<Full<Bytes>> {
    if cell.inbox.holds_a_key(&cell.lease) {
        text(StatusCode::OK, "ok")
    } else {
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "the guard holds no state key",
        )
    }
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
