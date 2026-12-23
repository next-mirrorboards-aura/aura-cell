//! `aura-cell`: komórka TEE (tylko Linux). Bez argumentów to nadzorca
//! ([`aura_cell::supervisor`]), który wiąże port komórki, port strażnika i port sondy i uruchamia
//! dzieci `aura-cell serve` (raport atestacji przez HTTPS i odpowiedzi sondom) i `aura-cell guard`
//! (strażnik). Każde dziecko dostaje swoje gniazda nasłuchujące i koniec łącza przez gniazdo
//! sterujące ([`aura_cell::control`]). Sondy kubeleta to `httpGet` na porcie sondy, na które
//! odpowiada `serve` ([`aura_cell::server::answer_probes`]).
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
            _ => {
                eprintln!("usage: aura-cell [serve|guard]");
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

    fn variable(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    /// Nadzorca: wiąże porty komórki, strażnika i sondy i nadzoruje dzieci tego samego pliku
    /// wykonywalnego.
    fn supervise() -> Outcome {
        // Porty idą pierwsze, przed czymkolwiek wolnym: najemca, który dzieli sieć poda, nie zajmie
        // ich w tym czasie. Nieudane wiązanie kończy nadzorcę.
        let socket = server::bind(config::port(variable)?)?;
        let guard_socket = server::bind(config::guard_port(variable)?)?;
        let probe_socket = server::bind_probe(config::probe_port(variable)?)?;
        // Przy porcie 0 związany port dał system: ten trafia do dziennika i do dzieci.
        let (port, guard_port, probe_port) = (
            server::bound_port(&socket)?,
            server::bound_port(&guard_socket)?,
            server::bound_port(&probe_socket)?,
        );
        tracing::info!(port, guard_port, probe_port, "holding the ports");

        // Najem, źródło raportów i środowisko strażnika sprawdza już nadzorca: zła konfiguracja kończy
        // start od razu (i zwalnia porty), zamiast pętli dzieci, które padają.
        config::lease(variable)?;
        config::source(variable)?;
        config::pod_probes(variable)?;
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
        aura_cell::token::prepare(&guard_config.common.token_file)?;
        let program = std::env::current_exe()?;
        guard_environment.push(config::guard_listen(guard_port));

        let serve = Child {
            role: "serve",
            program: program.clone(),
            arguments: vec!["serve".into()],
            environment: config::serve_environment(variables, port, probe_port),
            listeners: vec![socket.into(), probe_socket.into()],
        };
        let guard = Child {
            role: "guard",
            program,
            arguments: vec!["guard".into()],
            environment: guard_environment,
            listeners: vec![guard_socket.into()],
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
    /// Start dziecka od nadzorcy: gniazdo sterujące, generacja łącza, `N` gniazd nasłuchujących
    /// i koniec łącza.
    type Start<const N: usize> = (OwnedFd, u64, [OwnedFd; N], OwnedFd);

    /// Dziecko dostaje dokładnie `N` gniazd nasłuchujących: `serve` dwa, strażnik jedno.
    fn child<const N: usize>() -> Result<Start<N>, Box<dyn std::error::Error>> {
        let control = std::io::stdin().as_fd().try_clone_to_owned()?;
        let null = std::fs::File::open("/dev/null")?;
        rustix::stdio::dup2_stdin(&null)?;
        drop(null);
        match control::receive(&control)? {
            Some(Control::Start {
                generation,
                listeners,
                link,
            }) => {
                let listeners = <[OwnedFd; N]>::try_from(listeners).map_err(|listeners| {
                    format!("{} listeners from the supervisor, not {N}", listeners.len())
                })?;
                Ok((control, generation, listeners, link))
            }
            _ => Err("the first message of the supervisor is not a start".into()),
        }
    }

    /// Dziecko `serve`: raporty na gnieździe komórki i odpowiedzi sondom na gnieździe sondy od
    /// nadzorcy.
    fn serve() -> Outcome {
        harden()?;
        let port = config::port(variable)?;
        let probe_port = config::probe_port(variable)?;
        // Port od systemu zna tylko nadzorca: dziecko dostaje od niego port związany.
        if port == 0 || probe_port == 0 {
            return Err(
                "AURA_CELL_PORT or AURA_CELL_PROBE_PORT is 0: a child gets the bound port from its supervisor".into(),
            );
        }
        let lease = config::lease(variable)?;
        let (control, generation, [listener, probe], link) = child()?;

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
            [(listener, port), (probe, probe_port)],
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
        let (control, generation, [listener], link) = child()?;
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
        [(socket, port), (probe, probe_port)]: [(OwnedFd, u16); 2],
        cell: Arc<Cell>,
        mut receiver: Receiver,
        generation: u64,
    ) -> Outcome {
        // Dziecko nigdy nie wiąże portu samo: gniazda od nadzorcy albo błąd.
        let listener = server::inherited(socket, port)?;
        let probe = server::inherited(probe, probe_port)?;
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

        let limits = Limits {
            pod_probes: config::pod_probes(variable)?,
            ..Limits::CELL
        };
        server::serve(listener, probe, cell, limits, shutdown).await?;
        following
            .await
            .map_err(|error| format!("the control of the child: {error}"))??;

        Ok(())
    }
}
