//! `aura-cell`: komórka TEE. Bez argumentów podaje raport atestacji przez HTTPS na porcie
//! [`aura_cell::PORT`]; `aura-cell ready` to sonda operatora.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use aura_cell::binding::Binding;
use aura_cell::config::{self, Source};
use aura_cell::report::{self, Reporter, System, TSM_REPORT, Tsm};
use aura_cell::server::{self, Cell};
use tokio::signal::unix::{SignalKind, signal};

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .init();

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [] => serve(),
        [command] if command == "ready" => {
            match aura_cell::ready::ready(Path::new("/proc"), aura_cell::PORT) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    tracing::error!(%error, "not ready");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("usage: aura-cell [ready]");
            ExitCode::from(2)
        }
    }
}

fn serve() -> ExitCode {
    let reporter = match reporter() {
        Ok(reporter) => reporter,
        Err(error) => {
            tracing::error!(%error, "no attestation report");
            return ExitCode::FAILURE;
        }
    };

    let binding = match Binding::generate() {
        Ok(binding) => binding,
        Err(error) => {
            tracing::error!(%error, "no TLS key");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "no runtime");
            return ExitCode::FAILURE;
        }
    };

    let cell = Arc::new(Cell { reporter, binding });
    match runtime.block_on(run(cell)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "the cell stopped");
            ExitCode::FAILURE
        }
    }
}

/// Źródło raportu według ustawień; configfs montuje tylko, gdy operator na to pozwolił, a configfs
/// jeszcze nie ma.
fn reporter() -> Result<Reporter, Box<dyn std::error::Error>> {
    let source = config::source(|name| std::env::var(name).ok())?;
    let Source::Tsm { mount } = source else {
        tracing::info!("dev reports, without a TEE");
        return Ok(Reporter::Dev);
    };

    let base = Path::new(TSM_REPORT);
    if mount && !base.is_dir() {
        report::mount_configfs()?;
        tracing::info!(at = report::CONFIGFS, "mounted configfs");
    }

    let tsm = Tsm::open(Box::new(System), base)?;
    tracing::info!(platform = tsm.platform().name(), "configfs-tsm");

    Ok(Reporter::Tsm(tsm))
}

async fn run(cell: Arc<Cell>) -> Result<(), Box<dyn std::error::Error>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    // Komórka, która nie dostanie portu, kończy się błędem: gdy działa, port jest jej.
    let address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, aura_cell::PORT));
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, platform = cell.reporter.platform().name(), "serving");

    let shutdown = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        tracing::info!("stopping");
    };

    server::serve(listener, cell, shutdown).await?;

    Ok(())
}
