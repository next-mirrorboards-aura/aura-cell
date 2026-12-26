//! `aura-cell`: komórka TEE (tylko Linux), jeden obraz dla kontenerów komórki w podzie:
//!
//! - kontener komórki: `aura-cell` to nadzorca ([`aura_cell::supervisor`]), który wiąże port
//!   komórki, port strażnika i port sondy, a jego dziecko `aura-cell serve` daje raport atestacji
//!   przez HTTPS, przyjmuje sekrety i odpowiada sondom kubeleta
//!   ([`aura_cell::server::answer_probes`]);
//! - kontener strażnika: `aura-cell guard` to nadzorca, a jego dziecko `aura-cell guard serve`
//!   strażnik aury (crate `aura-guard`, AF-Q278);
//! - kontener łącznika, tylko przy niepustej liście połączeń (FW-338): `aura-cell connector` to nadzorca,
//!   a jego dziecko `aura-cell connector serve` łącznik usługi (crate `aura-connector`).
//!
//! Dziecko dostaje swoje gniazda przez gniazdo sterujące ([`aura_cell::control`]), a strażnik swój
//! port i łącze z `serve` przez gniazdo we wspólnym wolumenie ([`aura_cell::handover`]).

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
    use std::io;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;

    use aura_cell::binding::Binding;
    use aura_cell::config::{self, Source};
    use aura_cell::connector::Connector;
    use aura_cell::control::{self, Control, Handover, Receiver};
    use aura_cell::guard_link::GuardLink;
    use aura_cell::handover::{self, Given};
    use aura_cell::inbox::Inbox;
    use aura_cell::network::Network;
    use aura_cell::report::{self, Reporter, System, TSM_REPORT, Tsm};
    use aura_cell::secrets::{CellOpener, Recipient};
    use aura_cell::serve_link::ServeLink;
    use aura_cell::server::{self, Cell, Limits};
    use aura_cell::source::PodAddresses;
    use aura_cell::supervisor::{self, Child};
    use aura_connector::calls::Calls;
    use aura_connector::held::Held;
    use aura_guard::life::Started;
    use aura_guard::local::{self, Neighbour};
    use korea::envelope::Envelope as _;
    use korea::server::{Server, ServerEnvelope};
    use rustix::process::DumpableBehavior;
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio::task::JoinSet;

    pub fn main() -> ExitCode {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_target(false)
            // Wpis, którego nie da się sformatować albo zapisać, przepada bez śladu. Domyślnie biblioteka
            // zgłasza to przez `eprintln!`, a on przerywa proces, gdy standardowy błąd nie przyjmuje zapisu.
            .log_internal_errors(false)
            .init();

        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let outcome = match arguments.as_slice() {
            [] => supervise_the_cell(),
            ["serve"] => serve(),
            ["guard"] => supervise_the_guard(),
            ["guard", "serve"] => guard(),
            ["connector"] => supervise_the_connector(),
            ["connector", "serve"] => connector(),
            _ => {
                eprintln!("usage: aura-cell [guard | connector] [serve]");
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

    type Failure = Box<dyn std::error::Error>;
    type Outcome = Result<(), Failure>;

    fn variable(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn runtime() -> io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }

    /// Bez zrzutów pamięci i bez `ptrace` innych procesów tego użytkownika.
    fn hide() -> Outcome {
        Ok(rustix::process::set_dumpable_behavior(
            DumpableBehavior::NotDumpable,
        )?)
    }

    /// Pierwszy krok dziecka: pierwsze do zabicia przy braku pamięci (nadzorca zostaje), a potem
    /// [`hide`].
    ///
    /// Kolejność ma znaczenie: procesowi, którego nie wolno zrzucić, pliki `/proc/self` należą do
    /// roota, więc dziecko bez roota nie zapisałoby już `oom_score_adj`.
    /// Takie jest od razu dziecko z obrazu, którego binarki nikt poza rootem nie czyta: wtedy
    /// o kolejności przy braku pamięci decyduje jądro.
    fn harden() -> Outcome {
        match std::fs::write("/proc/self/oom_score_adj", "1000") {
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && !rustix::process::geteuid().is_root() =>
            {
                tracing::debug!(%error, "the order of the kernel when memory runs out");
            }
            written => written?,
        }
        hide()
    }

    /// Dziecko tego samego pliku wykonywalnego.
    fn child(
        arguments: &[&str],
        ports: &[(&str, u16)],
        sockets: Vec<Control>,
    ) -> io::Result<Child> {
        Ok(Child {
            program: std::env::current_exe()?,
            arguments: arguments.iter().map(Into::into).collect(),
            environment: config::environment(std::env::vars_os(), ports),
            sockets,
        })
    }

    /// Nadzorca komórki: wiąże porty komórki, strażnika i sondy i nadzoruje `serve`.
    fn supervise_the_cell() -> Outcome {
        // Porty idą pierwsze, przed czymkolwiek wolnym: najemca, który dzieli sieć poda, nie zajmie
        // ich w tym czasie. Nieudane wiązanie portu komórki albo sondy kończy nadzorcę; na port
        // strażnika, który może jeszcze trzymać strażnik sprzed restartu, nadzorca czeka.
        let socket = server::bind(config::port(variable)?)?;
        let probe = server::bind_probe(config::probe_port(variable)?)?;
        // Przy porcie 0 związany port dał system: ten trafia do dziennika i do dziecka.
        let (port, probe_port) = (server::bound_port(&socket)?, server::bound_port(&probe)?);
        tracing::info!(port, probe_port, "holding the ports");
        let guard_port = config::guard_port(variable)?;
        let runtime = runtime()?;
        let mut holding = Box::pin(supervisor::hold(guard_port));
        // Pierwsza próba od razu; następne, gdy trzeba, robi już nadzorca.
        let held = runtime.block_on(async {
            tokio::select! {
                biased;
                held = &mut holding => Some(held),
                () = std::future::ready(()) => None,
            }
        });

        hide()?;
        // Konfigurację sprawdza już nadzorca: zła kończy start od razu (i zwalnia porty), zamiast
        // pętli dzieci, które padają.
        config::source(variable)?;
        config::pod_probes(variable)?;
        config::guard_user(variable)?;
        let (guard, _) = config::guard_config(std::env::vars_os(), guard_port)?;
        Recipient::of(&guard)?;
        config::connections(variable)?;
        config::places(variable, &guard.common.guard.installation)?;
        config::connector_user(variable)?;

        let serve = child(
            &["serve"],
            &[
                ("AURA_CELL_PORT", port),
                ("AURA_CELL_PROBE_PORT", probe_port),
            ],
            vec![Control::Cell([socket.into(), probe.into()])],
        )?;
        runtime.block_on(supervisor::supervise(serve, async move {
            match held {
                Some(held) => held,
                None => holding.await,
            }
        }))?;

        Ok(())
    }

    /// Nadzorca strażnika: zakłada katalog pliku tokenu i nadzoruje strażnika. Portu nie trzyma:
    /// strażnik bierze go od `serve` ([`handover`]).
    fn supervise_the_guard() -> Outcome {
        hide()?;
        let (guard, _) = config::guard_config(std::env::vars_os(), config::guard_port(variable)?)?;
        // Katalog pliku tokenu w wolumenie tokenu zakłada nadzorca, raz, zanim strażnik wstanie.
        aura_cell::token::prepare(&guard.common.token_file)?;

        let guard = child(&["guard", "serve"], &[], Vec::new())?;
        runtime()?.block_on(supervisor::supervise(guard, std::future::pending()))?;

        Ok(())
    }

    /// Gniazdo sterujące od nadzorcy (stdin). Przechodzi na deskryptor z `CLOEXEC`, a na stdin
    /// idzie `/dev/null`: podproces dziecka nie dziedziczy gniazda, którym przychodzą porty.
    fn control_socket() -> io::Result<OwnedFd> {
        let control = std::io::stdin().as_fd().try_clone_to_owned()?;
        let null = std::fs::File::open("/dev/null")?;
        rustix::stdio::dup2_stdin(&null)?;
        Ok(control)
    }

    /// Dziecko `serve`: raporty i sekrety na gnieździe komórki, odpowiedzi sondom na gnieździe
    /// sondy i port strażnika dla jego kontenera, wszystkie gniazda od nadzorcy.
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
        let (guard, _) = config::guard_config(std::env::vars_os(), config::guard_port(variable)?)?;
        let recipient = Recipient::of(&guard)?;
        let places = config::places(variable, &guard.common.guard.installation)?;
        let connector = config::connections(variable)?.map(|connections| {
            let clock = aura_connector::held::system_clock();
            Arc::new(Connector::new(&guard, connections, places, clock))
        });
        let control = control_socket()?;
        let Some(Control::Cell([listener, probe])) = control::receive(&control)? else {
            return Err(
                "the first message of the supervisor is not the sockets of the cell".into(),
            );
        };

        let link = Arc::new(GuardLink::default());
        let inbox = Arc::new(Inbox::new(
            recipient,
            Arc::clone(&link),
            Arc::new(CellOpener {
                connector: connector.is_some(),
            }),
        ));
        let cell = Arc::new(Cell {
            reporter: reporter()?,
            binding: Binding::generate()?,
            inbox: Arc::clone(&inbox),
            connector: connector.clone(),
            network: Network::default(),
            pod: PodAddresses::read(Path::new("/proc"))?,
        });
        let limits = Limits {
            pod_probes: config::pod_probes(variable)?,
            ..Limits::CELL
        };
        let resolver = config::resolver(variable);
        let resolver = std::fs::read_to_string(&resolver)
            .map_err(|error| format!("{}: {error}", resolver.display()))?;
        let targets = config::network(variable, &resolver)?;
        let path = config::socket(variable);
        let user = config::guard_user(variable)?;
        let keys = config::keys_socket(variable);
        let questions = config::ledger_socket(variable);
        let connector_user = config::connector_user(variable)?;

        runtime()?.block_on(async move {
            // Dziecko nigdy nie wiąże portu samo: gniazda od nadzorcy albo błąd.
            let listener = server::inherited(listener, port)?;
            let probe = server::inherited(probe, probe_port)?;
            let address = listener.local_addr()?;
            tracing::info!(%address, platform = cell.reporter.platform().name(), "serving");

            tokio::spawn({
                let network = cell.network.clone();
                async move { network.follow(targets).await }
            });
            tokio::spawn(inbox.follow());
            let mut ledger = None;
            if let Some(connector) = connector {
                ledger = Some(handover::listen_for_questions(&questions)?);
                let listener = aura_connector::socket::listen(&keys)?;
                let link = Arc::clone(&link);
                tokio::spawn(async move { connector.run(listener, connector_user, &link).await });
            }
            let mut handing = Some((link, ledger));
            let stopping = stopped(Receiver::new(control)?, move |message| {
                let (Control::Guard(guard), Some((link, ledger))) = (message, handing.take())
                else {
                    return Err("another socket of the guard from the supervisor".into());
                };
                let socket = handover::listen(&path)?;
                std::thread::Builder::new()
                    .name("handover".to_owned())
                    .spawn(move || {
                        handover::give(&socket, &Handover { guard, ledger }, user, &link)
                    })?;
                Ok(())
            });
            tokio::pin!(stopping);
            let (stop, stopped) = oneshot::channel::<()>();
            let served = server::serve(listener, probe, cell, limits, async move {
                let _ = stopped.await;
            });
            tokio::pin!(served);
            let outcome = tokio::select! {
                served = &mut served => return Ok(served?),
                outcome = &mut stopping => outcome,
            };
            drop(stop);
            served.await?;
            outcome
        })
    }

    /// Dziecko strażnika (`aura_guard`). Port i łącze bierze od `serve` ([`handover::follow`]):
    /// klucz stanu przychodzi łączem ([`ServeLink`]), a stan strażnika nim wraca. Z końcem łącza
    /// strażnik przestaje przyjmować na tym porcie, a zaczęte wywołania kończy obok następnego. Na
    /// gnieździe pytań łącznika, jeśli `serve` je podało, odpowiada `aura_guard::local` do tego samego
    /// końca, ale zaczęte pytania przerywa: łącznik pyta od nowa.
    /// Koniec życia strażnika (awaria, której sam nie naprawi) to koniec dziecka: nadzorca
    /// uruchamia nowe z nowym łączem, a stary klucz oferty z nim ginie.
    fn guard() -> Outcome {
        harden()?;
        let (config, variables) =
            config::guard_config(std::env::vars_os(), config::guard_port(variable)?)?;
        let envelope = ServerEnvelope::read(&variables)?;
        let path = config::socket(variable);
        let connector = Neighbour::connector(config::connector_user(variable)?);
        let timeout = config.common.guard.chain_timeout.get();
        let control = control_socket()?;

        aura_guard::life::runtime()?.block_on(async move {
            let (deliver, deliveries) = mpsc::channel(1);
            let Started {
                guard,
                ledger,
                life,
                stage,
                addressee,
            } = aura_guard::life::start(config, deliveries)?;
            let link = ServeLink::new(addressee, stage, deliver)?;
            tokio::spawn(Arc::clone(&link).push());
            let (give, mut given) = mpsc::channel(1);
            std::thread::Builder::new()
                .name("handover".to_owned())
                .spawn(move || handover::follow(&path, &link, &give))?;

            let stopping = stopped(Receiver::new(control)?, |_| {
                Err("a socket for the guard from its supervisor".into())
            });
            tokio::pin!(stopping, life);
            let (closing, closed) = watch::channel(false);
            let mut servers = JoinSet::new();
            let outcome = loop {
                tokio::select! {
                    outcome = &mut stopping => break outcome,
                    ended = &mut life => return Err(format!("the guard ended: {ended}").into()),
                    Some(served) = servers.join_next() => served??,
                    taken = given.recv() => {
                        let Given { sockets, over } =
                            taken.ok_or("the thread of the port of the guard ended")?;
                        if let Some(listener) = sockets.ledger {
                            let listener = std::os::unix::net::UnixListener::from(listener);
                            listener.set_nonblocking(true)?;
                            let listener = tokio::net::UnixListener::from_std(listener)?;
                            let ledger = Arc::clone(&ledger);
                            let end = end(over.clone(), closed.clone());
                            servers.spawn(async move {
                                tokio::select! {
                                    never = local::serve(listener, connector, ledger, timeout) => match never {},
                                    () = end => Ok(()),
                                }
                            });
                        }
                        let server = Server::on(sockets.guard.into(), &envelope)?;
                        tracing::info!(address = %server.local_addr(), "guarding");
                        let guard = guard.clone();
                        let limits = guard.limits();
                        let end = end(over, closed.clone());
                        servers.spawn(server.serve_http(guard, limits, end));
                    }
                }
            };
            let _ = closing.send(true);
            while let Some(served) = servers.join_next().await {
                served??;
            }
            outcome
        })
    }

    /// Koniec łącza `over` albo dziecka `closed`.
    async fn end(mut over: watch::Receiver<()>, mut closed: watch::Receiver<bool>) {
        tokio::select! {
            _ = over.changed() => {}
            _ = closed.wait_for(|closed| *closed) => {}
        }
    }

    /// Nadzorca łącznika.
    fn supervise_the_connector() -> Outcome {
        hide()?;
        config::program_user(variable)?;
        let connector = child(&["connector", "serve"], &[], Vec::new())?;
        runtime()?.block_on(supervisor::supervise(connector, std::future::pending()))?;

        Ok(())
    }

    /// Dziecko łącznika (`aura_connector`): najpierw słucha programu, potem łączy się z `serve` po klucze,
    /// więc program, który dzwoni od razu, dostaje odmowę z powodem, a nie brak gniazda. Koniec łącza zabiera
    /// klucze, a następne łącze daje je znowu.
    fn connector() -> Outcome {
        harden()?;
        let program = config::program_user(variable)?;
        let calls = config::connector_socket(variable);
        let keys = config::keys_socket(variable);
        let questions = config::ledger_socket(variable);
        let control = control_socket()?;

        runtime()?.block_on(async move {
            let listener = aura_connector::socket::listen(&calls)?;
            tracing::info!(at = %calls.display(), "taking the calls of the program");
            let held = Arc::new(Held::new(aura_connector::held::system_clock()));
            let calls = Arc::new(Calls::new(
                Arc::clone(&held),
                aura_connector::route::Guard::at(&questions),
                aura_connector::outgoing::system_network(),
            ));
            let stopping = stopped(Receiver::new(control)?, |_| {
                Err("a socket for the connector from its supervisor".into())
            });
            tokio::select! {
                outcome = stopping => outcome,
                never = aura_connector::calls::serve(&listener, program, calls) => match never {},
                never = aura_connector::link::follow(&keys, &held) => match never {},
                never = held.expire() => match never {},
            }
        })
    }

    /// Czeka na SIGTERM, SIGINT albo koniec gniazda sterującego i przez ten czas podaje `take`
    /// każdą wiadomość nadzorcy.
    async fn stopped(mut receiver: Receiver, mut take: impl FnMut(Control) -> Outcome) -> Outcome {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        loop {
            tokio::select! {
                _ = terminate.recv() => break,
                _ = interrupt.recv() => break,
                message = receiver.next() => match message? {
                    Some(message) => take(message)?,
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
    fn reporter() -> Result<Reporter, Failure> {
        let source = config::source(variable)?;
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
}
