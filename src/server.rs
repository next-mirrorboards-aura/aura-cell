//! Serwer HTTPS komórki: HTTP/1.1 przez TLS z kluczem [`Binding`].
//!
//! - `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>}`
//!   daje `{"report", "cert_chain", "tee_platform", "auxblob", "tls_bound"}`; `report_data`
//!   raportu to [`crate::binding::nonce_data`] najmu komórki i nonce albo, z `bind_tls`,
//!   [`crate::binding::tls_data`] najmu, klucza i nonce (FW-279). Nieznane pola to 400. Odpowiedź
//!   nie niesie najmu: klient bierze go z własnego zapytania albo z łańcucha.
//! - `GET /info` daje `{"tee_platform", "protocol_version", "tls_public_key"}`.
//! - `GET /healthz` daje `ok`.
//!
//! Błędy to krótki tekst (`text/plain`): 400 i 413 dla żądania, 429 ponad limit tempa raportów
//! ([`crate::rate`]), 503, gdy nie ma raportu (szczegół idzie tylko do dziennika), 404 i 405.
//!
//! Każde połączenie niesie jedno żądanie (bez keep-alive) i ma [`Limits::connection`] na całość:
//! uzgodnienie TLS, żądanie z ciałem i odpowiedź. Połączenie, które sączy ciało, nie trzyma więc
//! miejsca z [`MAX_CONNECTIONS`] dłużej.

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

use crate::binding::{Binding, BindingError, nonce_data};
use crate::lease::Lease;
use crate::rate::{Bucket, REPORT_BURST, REPORTS_PER_SECOND};
use crate::report::Reporter;

/// Wersja protokołu w `/info`: 6 od najmu w `report_data`; 5 to `report_data` ze znacznikiem
/// rodzaju bez najmu (FW-279), a 4 sidecar Go, który niósł nonce bez zmian.
pub const PROTOCOL_VERSION: &str = "6";

/// Najdłuższe uzgadnianie TLS i najdłuższe czekanie na nagłówki żądania.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Najwięcej połączeń naraz; kolejne czekają na wolne miejsce.
pub const MAX_CONNECTIONS: usize = 64;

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
}

impl Limits {
    /// Limity komórki.
    pub const CELL: Limits = Limits {
        connection: CONNECTION_TIMEOUT,
        reports_per_second: REPORTS_PER_SECOND,
        report_burst: REPORT_BURST,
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

/// Komórka: źródło raportu i klucz TLS.
#[derive(Debug)]
pub struct Cell {
    pub reporter: Reporter,
    pub binding: Binding,
    /// Najem komórki z `AURA_CELL_LEASE`, który wiąże każdy raport.
    pub lease: Lease,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuoteRequest {
    nonce: String,
    #[serde(default)]
    bind_tls: bool,
}

#[derive(Serialize)]
struct QuoteResponse<'a> {
    report: String,
    /// Zawsze pusty: łańcuch certyfikatów platformy pobiera weryfikujący.
    cert_chain: &'a str,
    tee_platform: &'a str,
    auxblob: String,
    tls_bound: bool,
}

#[derive(Serialize)]
struct InfoResponse<'a> {
    tee_platform: &'a str,
    protocol_version: &'a str,
    tls_public_key: String,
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
    let reports = Arc::new(Bucket::new(
        limits.reports_per_second,
        limits.report_burst,
        Instant::now(),
    ));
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

        let acceptor = acceptor.clone();
        let cell = Arc::clone(&cell);
        let reports = Arc::clone(&reports);
        tokio::spawn(async move {
            let _slot = slot;
            let connection = connect(acceptor, stream, cell, reports);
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
    cell: Arc<Cell>,
    reports: Arc<Bucket>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| "the TLS handshake timed out")??;

    let service =
        service_fn(move |request| handle(Arc::clone(&cell), Arc::clone(&reports), request));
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
    reports: Arc<Bucket>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = match (request.uri().path(), request.method()) {
        ("/quote", &Method::POST) => quote(&cell, &reports, request).await,
        ("/info", &Method::GET) => info(&cell),
        ("/healthz", &Method::GET) => text(StatusCode::OK, "ok"),
        ("/quote" | "/info" | "/healthz", _) => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    };

    Ok(response)
}

async fn quote(
    cell: &Arc<Cell>,
    reports: &Bucket,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let body = match Limited::new(request.into_body(), MAX_BODY).collect().await {
        Ok(body) => body.to_bytes(),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => {
            return text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is larger than 4096 bytes",
            );
        }
        Err(_) => return text(StatusCode::BAD_REQUEST, "the request body broke off"),
    };

    let Ok(request) = serde_json::from_slice::<QuoteRequest>(&body) else {
        return text(
            StatusCode::BAD_REQUEST,
            "the request is not {\"nonce\", \"bind_tls\"} in JSON",
        );
    };

    let Ok(nonce) = STANDARD.decode(&request.nonce) else {
        return text(StatusCode::BAD_REQUEST, "the nonce is not base64");
    };

    let Ok(nonce) = <[u8; 64]>::try_from(nonce.as_slice()) else {
        return text(StatusCode::BAD_REQUEST, "the nonce is not 64 bytes");
    };

    let report_data = if request.bind_tls {
        cell.binding.bound(&cell.lease, &nonce)
    } else {
        nonce_data(&cell.lease, &nonce)
    };

    if !reports.take(Instant::now()) {
        let mut response = text(StatusCode::TOO_MANY_REQUESTS, "too many reports");
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        return response;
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
    })
}

fn info(cell: &Cell) -> Response<Full<Bytes>> {
    json(&InfoResponse {
        tee_platform: cell.reporter.platform().name(),
        protocol_version: PROTOCOL_VERSION,
        tls_public_key: STANDARD.encode(cell.binding.spki()),
    })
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
