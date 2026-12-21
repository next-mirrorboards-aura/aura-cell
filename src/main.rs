//! `aura-cell`: komórka TEE. Bez argumentów to nadzorca ([`aura_cell::supervisor`]), który wiąże
//! port komórki i uruchamia część roboczą `aura-cell serve`; ta podaje raport atestacji przez
//! HTTPS na gnieździe od nadzorcy. `aura-cell ready` to sonda operatora.

use std::os::fd::AsFd;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use aura_cell::binding::Binding;
use aura_cell::config::{self, Source};
use aura_cell::report::{self, Reporter, System, TSM_REPORT, Tsm};
use aura_cell::server::{self, Cell, Limits};
use tokio::signal::unix::{SignalKind, signal};

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .init();

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match arguments.as_slice() {
        [] => supervise(),
        [command] if command == "serve" => serve(),
        [command] if command == "ready" => ready(),
        _ => {
            eprintln!("usage: aura-cell [serve|ready]");
            return ExitCode::from(2);
        }
    };

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "aura-cell");
            ExitCode::FAILURE
        }
    }
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn port() -> Result<u16, config::ConfigError> {
    config::port(|name| std::env::var(name).ok())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Nadzorca: wiąże port i nadzoruje części robocze tego samego pliku wykonywalnego.
fn supervise() -> Outcome {
    let port = port()?;
    // Najem i źródło raportów sprawdza już nadzorca: zła konfiguracja kończy start od razu, zanim
    // komórka zajmie port, zamiast pętli części roboczych, które padają.
    config::lease(|name| std::env::var(name).ok())?;
    config::source(|name| std::env::var(name).ok())?;
    let program = std::env::current_exe()?;
    let socket = server::bind(port)?;
    // Przy porcie 0 związany port dał system: ten trafia do dziennika i do części roboczych.
    tracing::info!(port = server::bound_port(&socket)?, "holding the port");
    let runtime = runtime()?;

    runtime.block_on(aura_cell::supervisor::supervise(socket.into(), program))?;

    Ok(())
}

/// Część robocza: raporty na gnieździe od nadzorcy (stdin).
fn serve() -> Outcome {
    let port = port()?;
    // Port od systemu zna tylko nadzorca: część robocza dostaje od niego port związany.
    if port == 0 {
        return Err("AURA_CELL_PORT is 0: a worker gets the bound port from its supervisor".into());
    }
    let lease = config::lease(|name| std::env::var(name).ok())?;

    // Część robocza pada pierwsza przy braku pamięci: nadzorca, który trzyma port, zostaje.
    #[cfg(target_os = "linux")]
    std::fs::write("/proc/self/oom_score_adj", "1000")?;

    let reporter = reporter()?;
    let binding = Binding::generate()?;
    let runtime = runtime()?;

    let socket = std::io::stdin().as_fd().try_clone_to_owned()?;
    let cell = Arc::new(Cell {
        reporter,
        binding,
        lease,
    });
    runtime.block_on(run(socket, port, cell))
}

/// Sonda: nadzorca jest PID 1 kontenera.
fn ready() -> Outcome {
    Ok(aura_cell::ready::ready(Path::new("/proc"), port()?, 1)?)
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

async fn run(socket: std::os::fd::OwnedFd, port: u16, cell: Arc<Cell>) -> Outcome {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    // Część robocza nigdy nie wiąże portu sama: gniazdo od nadzorcy albo błąd.
    let listener = server::inherited(socket, port)?;
    let address = listener.local_addr()?;
    tracing::info!(%address, platform = cell.reporter.platform().name(), "serving");

    let shutdown = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        tracing::info!("stopping");
    };

    server::serve(listener, cell, Limits::CELL, shutdown).await?;

    Ok(())
}
