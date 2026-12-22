//! `aura-cell`: komórka TEE (tylko Linux). Bez argumentów to nadzorca
//! ([`aura_cell::supervisor`]), który wiąże port komórki i port strażnika i uruchamia dzieci
//! `aura-cell serve` (raport atestacji przez HTTPS) i `aura-cell guard` (strażnik). Każde dziecko
//! dostaje swój listener i koniec łącza przez gniazdo sterujące ([`aura_cell::control`]).
//! `aura-cell started` i `aura-cell ready` to sondy operatora (startu i gotowości).
//!
//! `guard` to strażnik aury (crate `aura-guard`) w tym samym procesie co jego łącze z `serve`
//! (AF-Q278): obraz komórki niesie jedną binarkę.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    return cell::main();
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("aura-cell runs only on Linux");
        ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
mod cell {
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;

    use aura_cell::binding::Binding;
    use aura_cell::config::{self, Source};
    use aura_cell::control::{self, Control, Receiver};
    use aura_cell::guard_link::GuardLink;
    use aura_cell::inbox::Inbox;
    use aura_cell::report::{self, Reporter, System, TSM_REPORT, Tsm};
    use aura_cell::secrets::CellOpener;
    use aura_cell::serve_link::ServeLink;
    use aura_cell::server::{self, Cell, Limits};
    use aura_cell::source::PodAddresses;
    use aura_cell::supervisor::Child;
    use aura_guard::life::Started;
    use korea::envelope::{Envelope as _, Variables};
    use korea::server::ServerEnvelope;
    use tokio::signal::unix::{SignalKind, signal};

    pub fn main() -> ExitCode {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_target(false)
            .init();

        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let outcome = match arguments.as_slice() {
            [] => supervise(),
            [command] if command == "serve" => serve(),
            [command] if command == "guard" => guard(),
            [command] if command == "started" => started(),
            [command] if command == "ready" => ready(),
            _ => {
                eprintln!("usage: aura-cell [serve|guard|ready]");
                return ExitCode::from(2);
            }
        };

        // Sondę czyta kubelet: jej wynik to samo zdanie, bez znacznika czasu dziennika, a w zdarzeniu
        // poda stoi całe (powód gotowości, aura_cell::ready::NotReady).
        let probe =
            matches!(arguments.as_slice(), [command] if command == "started" || command == "ready");
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) if probe => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
            Err(error) => {
                tracing::error!(%error, "aura-cell");
                ExitCode::FAILURE
            }
        }
    }

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    fn variable(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    /// Nadzorca: wiąże oba porty i nadzoruje dzieci tego samego pliku wykonywalnego.
    fn supervise() -> Outcome {
        let port = config::port(variable)?;
        let guard_port = config::guard_port(variable)?;
        // Najem, źródło raportów i środowisko strażnika sprawdza już nadzorca: zła konfiguracja kończy
        // start od razu, zanim komórka zajmie porty, zamiast pętli dzieci, które padają.
        config::lease(variable)?;
        config::source(variable)?;
        let variables: Vec<_> = std::env::vars_os().collect();
        let mut guard_environment = config::guard_environment(variables.clone())?;
        // Konfigurację strażnika czyta strażnik, z adresem nasłuchu, który podaje mu nadzorca.
        let guard_config = aura_guard::config::Config::read(&Variables::from_os_pairs(
            guard_environment
                .iter()
                .cloned()
                .chain([config::guard_listen(guard_port)]),
        ))?;
        // Katalog pliku tokenu w wolumenie tokenu zakłada nadzorca, zanim strażnik wstanie.
        aura_cell::token::prepare(&guard_config.token_file)?;
        let program = std::env::current_exe()?;

        let socket = server::bind(port)?;
        let guard_socket = server::bind(guard_port)?;
        // Przy porcie 0 związany port dał system: ten trafia do dziennika i do dzieci.
        let (port, guard_port) = (
            server::bound_port(&socket)?,
            server::bound_port(&guard_socket)?,
        );
        tracing::info!(port, guard_port, "holding the ports");
        guard_environment.push(config::guard_listen(guard_port));

        let serve = Child {
            role: "serve",
            program: program.clone(),
            arguments: vec!["serve".into()],
            environment: config::serve_environment(variables, port),
            listener: socket.into(),
        };
        let guard = Child {
            role: "guard",
            program,
            arguments: vec!["guard".into()],
            environment: guard_environment,
            listener: guard_socket.into(),
        };
        runtime()?.block_on(aura_cell::supervisor::supervise(serve, guard))?;

        Ok(())
    }

    /// Pierwszy krok dziecka: bez zrzutów pamięci i bez `ptrace` innych procesów tego użytkownika
    /// (M1 przeglądu planu S4) i pierwsze do zabicia przy braku pamięci (nadzorca, który trzyma
    /// porty, zostaje).
    ///
    /// `oom_score_adj` idzie przed `NotDumpable`: po nim pliki `/proc/self` należą do roota, więc
    /// dziecko bez roota (osobne UID po S4.10) nie zapisałoby go (L-3 przeglądu kodu S4).
    fn harden() -> Outcome {
        std::fs::write("/proc/self/oom_score_adj", "1000")?;
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
        Ok(())
    }

    /// [`Control::Start`] od nadzorcy z gniazda sterującego (stdin). Gniazdo przechodzi na
    /// deskryptor z `CLOEXEC`, a na stdin idzie `/dev/null`: podproces dziecka nie dziedziczy
    /// gniazda, którym przychodzą końce łącza (L-2 przeglądu kodu S4).
    fn child() -> Result<(OwnedFd, u64, OwnedFd, OwnedFd), Box<dyn std::error::Error>> {
        let control = std::io::stdin().as_fd().try_clone_to_owned()?;
        let null = std::fs::File::open("/dev/null")?;
        rustix::stdio::dup2_stdin(&null)?;
        drop(null);
        match control::receive(&control)? {
            Some(Control::Start {
                generation,
                listener,
                link,
            }) => Ok((control, generation, listener, link)),
            _ => Err("the first message of the supervisor is not a start".into()),
        }
    }

    /// Dziecko `serve`: raporty na listenerze od nadzorcy.
    fn serve() -> Outcome {
        harden()?;
        let port = config::port(variable)?;
        // Port od systemu zna tylko nadzorca: dziecko dostaje od niego port związany.
        if port == 0 {
            return Err(
                "AURA_CELL_PORT is 0: a child gets the bound port from its supervisor".into(),
            );
        }
        let lease = config::lease(variable)?;
        let (control, generation, listener, link) = child()?;

        let reporter = reporter()?;
        let binding = Binding::generate()?;
        let runtime = runtime()?;

        let link = {
            let guard_link = Arc::new(GuardLink::default());
            guard_link.relink(generation, link)?;
            guard_link
        };
        let inbox = Arc::new(Inbox::new(Arc::clone(&link), Arc::new(CellOpener)));
        let pod = PodAddresses::read(Path::new("/proc"))?;
        let cell = Arc::new(Cell {
            reporter,
            binding,
            lease,
            inbox,
            pod,
        });
        runtime.block_on(run(
            listener,
            port,
            cell,
            Receiver::new(control)?,
            generation,
        ))
    }

    /// Dziecko `guard`: strażnik aury (`aura_guard`) na listenerze od nadzorcy. Konfigurację czyta
    /// ze środowiska, które nadzorca mu podał (jego koperty, najem i adres nasłuchu), klucz stanu
    /// dostaje od `serve` łączem ([`ServeLink`]), a jego stan wraca tym łączem do `serve`. Koniec
    /// życia strażnika (awaria, której sam nie naprawi) to koniec dziecka: nadzorca uruchamia
    /// nowe z nowym łączem, a stary klucz oferty z nim ginie.
    fn guard() -> Outcome {
        harden()?;
        let variables = Variables::from_os_pairs(std::env::vars_os());
        let config = aura_guard::config::Config::read(&variables)?;
        let envelope = ServerEnvelope::read(&variables)?;
        let (control, generation, listener, link) = child()?;
        let runtime = runtime()?;
        runtime.block_on(async move {
            let mut receiver = Receiver::new(control)?;
            let (deliver, deliveries) = tokio::sync::mpsc::channel(1);
            let Started {
                guard,
                life,
                stage,
                addressee,
                serving,
            } = aura_guard::life::start(config, deliveries)?;
            let serve_link = ServeLink::new(addressee, stage, deliver)?;
            serve_link.relink(generation, link)?;
            tokio::spawn(Arc::clone(&serve_link).push());

            let server =
                korea::server::Server::on(std::net::TcpListener::from(listener), &envelope)?
                    .ready_when(serving);
            tracing::info!(address = %server.local_addr(), generation, "guarding");
            let (stopping, stop) = tokio::sync::oneshot::channel();
            let following = tokio::spawn(async move {
                let outcome = stopped(&mut receiver, |generation, link| {
                    serve_link
                        .relink(generation, link)
                        .map_err(|error| error.to_string())
                })
                .await;
                let _ = stopping.send(());
                outcome
            });
            let shutdown = async move {
                let _ = stop.await;
            };
            tokio::select! {
                served = server.serve_http(guard, &[], shutdown) => served?,
                ended = life => return Err(format!("the guard ended: {ended}").into()),
            }
            following.await??;
            Ok(())
        })
    }

    /// Sonda startu: nadzorca jest PID 1 kontenera.
    fn started() -> Outcome {
        Ok(aura_cell::ready::started(
            Path::new("/proc"),
            config::port(variable)?,
            config::guard_port(variable)?,
            1,
        )?)
    }

    /// Sonda gotowości: nadzorca jest PID 1 kontenera.
    fn ready() -> Outcome {
        Ok(aura_cell::ready::ready(
            Path::new("/proc"),
            config::port(variable)?,
            config::guard_port(variable)?,
            1,
        )?)
    }

    /// Czeka na SIGTERM, SIGINT albo koniec gniazda sterującego i przez ten czas podaje
    /// `relink` każde nowe łącze od nadzorcy.
    async fn stopped(
        receiver: &mut Receiver,
        mut relink: impl FnMut(u64, OwnedFd) -> Result<(), String>,
    ) -> Result<(), String> {
        let signals = |kind| signal(kind).map_err(|error| error.to_string());
        let mut terminate = signals(SignalKind::terminate())?;
        let mut interrupt = signals(SignalKind::interrupt())?;
        loop {
            tokio::select! {
                _ = terminate.recv() => break,
                _ = interrupt.recv() => break,
                message = receiver.next() => match message.map_err(|error| error.to_string())? {
                    Some(Control::Relink { generation, link }) => {
                        relink(generation, link)?;
                        tracing::info!(generation, "a new link");
                    }
                    Some(Control::Start { .. }) => {
                        return Err("a second start from the supervisor".to_owned());
                    }
                    None => {
                        tracing::info!("the supervisor is gone");
                        break;
                    }
                },
            }
        }
        tracing::info!("stopping");
        Ok(())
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

    async fn run(
        socket: OwnedFd,
        port: u16,
        cell: Arc<Cell>,
        mut receiver: Receiver,
        generation: u64,
    ) -> Outcome {
        // Dziecko nigdy nie wiąże portu samo: gniazdo od nadzorcy albo błąd.
        let listener = server::inherited(socket, port)?;
        let address = listener.local_addr()?;
        tracing::info!(%address, generation, platform = cell.reporter.platform().name(), "serving");

        let (stopping, stop) = tokio::sync::oneshot::channel();
        let inbox = Arc::clone(&cell.inbox);
        tokio::spawn(Arc::clone(&inbox).follow());
        let following = tokio::spawn(async move {
            let outcome = stopped(&mut receiver, |generation, link| {
                inbox
                    .link
                    .relink(generation, link)
                    .map_err(|error| error.to_string())
            })
            .await;
            let _ = stopping.send(());
            outcome
        });
        let shutdown = async move {
            let _ = stop.await;
        };

        server::serve(listener, cell, Limits::CELL, shutdown).await?;
        following
            .await
            .map_err(|error| format!("the control of the child: {error}"))??;

        Ok(())
    }
}
