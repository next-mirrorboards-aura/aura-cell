//! Serwer HTTPS komórki: HTTP/1.1 przez TLS z kluczem [`Binding`].
//!
//! - `POST /quote` z `{"nonce": <base64 dokładnie 64 bajtów>, "bind_tls": <bool, domyślnie false>}`
//!   daje `{"report", "cert_chain", "tee_platform", "auxblob", "tls_bound"}`; `report_data`
//!   raportu to nonce albo, z `bind_tls`, [`crate::binding::bound`] klucza i nonce. Nieznane pola
//!   to 400.
//! - `GET /info` daje `{"tee_platform", "protocol_version", "tls_public_key"}`.
//! - `GET /healthz` daje `ok`.
//!
//! Błędy to krótki tekst (`text/plain`): 400 i 413 dla żądania, 503, gdy nie ma raportu (szczegół
//! idzie tylko do dziennika), 404 i 405.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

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

use crate::binding::{Binding, BindingError};
use crate::report::Reporter;

/// Wersja protokołu w `/info`.
pub const PROTOCOL_VERSION: &str = "4";

/// Najdłuższe uzgadnianie TLS i najdłuższe czekanie na nagłówki żądania.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Najwięcej połączeń naraz; kolejne czekają na wolne miejsce.
pub const MAX_CONNECTIONS: usize = 64;

/// Największe ciało żądania: `/quote` ma około 110 bajtów.
pub const MAX_BODY: usize = 4096;

/// Komórka: źródło raportu i klucz TLS.
#[derive(Debug)]
pub struct Cell {
    pub reporter: Reporter,
    pub binding: Binding,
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

/// Obsługuje połączenia z `listener`, aż skończy się `shutdown`.
pub async fn serve(
    listener: TcpListener,
    cell: Arc<Cell>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BindingError> {
    let acceptor = TlsAcceptor::from(Arc::new(cell.binding.server_config()?));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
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
        tokio::spawn(async move {
            let _slot = slot;
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(error)) => {
                    tracing::debug!(%peer, %error, "TLS handshake");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };

            let service = service_fn(move |request| handle(Arc::clone(&cell), request));
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HANDSHAKE_TIMEOUT)
                .serve_connection(TokioIo::new(tls), service);
            if let Err(error) = connection.await {
                tracing::debug!(%peer, %error, "connection");
            }
        });
    }
}

async fn handle(
    cell: Arc<Cell>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let response = match (request.uri().path(), request.method()) {
        ("/quote", &Method::POST) => quote(&cell, request).await,
        ("/info", &Method::GET) => info(&cell),
        ("/healthz", &Method::GET) => text(StatusCode::OK, "ok"),
        ("/quote" | "/info" | "/healthz", _) => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => text(StatusCode::NOT_FOUND, "not found"),
    };

    Ok(response)
}

async fn quote(cell: &Arc<Cell>, request: Request<Incoming>) -> Response<Full<Bytes>> {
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
        cell.binding.bound(&nonce)
    } else {
        nonce
    };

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
