//! Nadzorca kontenera (tylko Linux): `aura-cell` bez argumentów w kontenerze komórki
//! i `aura-cell guard` w kontenerze strażnika. Każdy ma jedno dziecko z tego samego pliku
//! wykonywalnego: `aura-cell serve` (raporty i sekrety) i `aura-cell guard serve` (strażnik).
//!
//! Proces najemcy dzieli sieć poda. Gdy dziecko komórki pada, a jego port byłby wolny, najemca
//! mógłby go zająć i odpowiadać jako komórka, jako strażnik albo jako `serve` na porcie sondy.
//! Nadzorca komórki wiąże więc wszystkie trzy porty sam ([`crate::server::bind`],
//! [`crate::server::bind_probe`]) i trzyma je przez całe życie kontenera. Nie obsługuje żadnego
//! połączenia. Nadzorca strażnika nie trzyma portu: gniazdo strażnika przychodzi z kontenera
//! komórki ([`crate::handover`]).
//!
//! Dziecko dostaje jako fd 0 swój koniec gniazda sterującego ([`crate::control`]), a przez nie
//! gniazda, które trzyma dla niego nadzorca ([`Child::sockets`]). Gniazdo portu strażnika może
//! przyjść później: port, który trzyma jeszcze strażnik sprzed restartu kontenera komórki,
//! nadzorca wiąże ponownie, aż się uda ([`hold`]), i dopiero wtedy podaje dziecku.
//!
//! Dziecko dostaje środowisko jawną listą ([`Child::environment`]), bez dziedziczenia
//! środowiska nadzorcy. Dziecko, które się skończy (albo nie da się go wystartować lub sterować),
//! wraca po przerwie [`Backoff`]: od 100 ms, dwa razy dłuższej z każdą szybką awarią,
//! najwyżej 5 s, i znów 100 ms po minucie pracy. Portów restart nie rusza. Połączenie, które
//! przyjdzie w przerwie, czeka w kolejce gniazda na nowe dziecko.
//!
//! SIGTERM i SIGINT: dziecko dostaje SIGTERM, a po [`STOP_TIMEOUT`] SIGKILL. Jako PID 1 kontenera
//! nadzorca zbiera każde dziecko, które się skończy (także osierocone).

use std::ffi::OsString;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitOptions, WaitStatus};
use tokio::signal::unix::{Signal as Signals, SignalKind, signal};

use crate::control::{self, Control};

/// Najkrótsza przerwa przed nowym dzieckiem.
pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
/// Najdłuższa przerwa przed nowym dzieckiem.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Praca dziecka, po której przerwa wraca do [`BACKOFF_MIN`].
pub const BACKOFF_RESET: Duration = Duration::from_secs(60);
/// Najdłuższe czekanie na dziecko po SIGTERM, zanim nadzorca je zabije.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Przerwa między próbami związania portu, który ktoś jeszcze trzyma.
pub const REBIND: Duration = Duration::from_millis(100);

/// Przerwy przed kolejnymi startami jednego dziecka.
#[derive(Debug)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff { next: BACKOFF_MIN }
    }
}

impl Backoff {
    /// Przerwa po dziecku, które pracowało `ran`.
    pub fn after(&mut self, ran: Duration) -> Duration {
        if ran >= BACKOFF_RESET {
            self.next = BACKOFF_MIN;
        }
        let pause = self.next;
        self.next = (self.next * 2).min(BACKOFF_MAX);

        pause
    }
}

/// Dziecko nadzorcy: program z argumentami, jawne środowisko i gniazda, które nadzorca dla niego
/// trzyma.
#[derive(Debug)]
pub struct Child {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    /// Całe środowisko dziecka; nic poza tą listą nie przechodzi.
    pub environment: Vec<(OsString, OsString)>,
    /// Gniazda dla każdego kolejnego procesu dziecka, każda wiadomość w tej kolejności.
    pub sockets: Vec<Control>,
}

#[derive(Debug)]
enum State {
    Running {
        pid: Pid,
        control: OwnedFd,
        started: Instant,
    },
    Waiting {
        until: tokio::time::Instant,
    },
}

/// Dziecko i jego stan.
#[derive(Debug)]
struct Slot {
    child: Child,
    backoff: Backoff,
    restarts: u64,
    state: State,
}

impl Slot {
    fn new(child: Child) -> Slot {
        Slot {
            child,
            backoff: Backoff::default(),
            restarts: 0,
            state: State::Waiting {
                until: tokio::time::Instant::now(),
            },
        }
    }

    /// Uruchamia dziecko. To, którego nie da się wystartować ani sterować, idzie w przerwę, jak to,
    /// które się skończyło.
    fn start(&mut self) {
        match spawn(&self.child) {
            Ok((pid, control)) => {
                tracing::info!(pid = pid.as_raw_nonzero().get(), "child started");
                self.state = State::Running {
                    pid,
                    control,
                    started: Instant::now(),
                };
            }
            Err(error) => {
                tracing::error!(%error, "the child did not start");
                self.pause(Duration::ZERO);
            }
        }
    }

    /// Przerwa po dziecku, które pracowało `ran`.
    fn pause(&mut self, ran: Duration) {
        self.restarts += 1;
        let pause = self.backoff.after(ran);
        tracing::error!(
            restarts = self.restarts,
            pause_ms = pause.as_millis() as u64,
            "the child comes back"
        );
        self.state = State::Waiting {
            until: tokio::time::Instant::now() + pause,
        };
    }

    /// Dokłada dziecku gniazda `sockets`: działające dostaje je od razu, a każde następne ze
    /// startem. Dziecko, które ich nie przyjmie (nie czyta gniazda sterującego), nadzorca zabija:
    /// wróci po przerwie.
    fn add(&mut self, sockets: Control) {
        if let State::Running { pid, control, .. } = &self.state {
            let sent = sockets
                .try_clone()
                .and_then(|sockets| control::send(control, sockets));
            if let Err(error) = sent {
                tracing::error!(%error, "the child takes no sockets; killing it");
                let _ = rustix::process::kill_process(*pid, Signal::KILL);
            }
        }
        self.child.sockets.push(sockets);
    }

    /// Proces `pid` się skończył ze stanem `status`: gdy to dziecko, przerwa.
    fn ended(&mut self, pid: Pid, status: WaitStatus) {
        if let State::Running {
            pid: running,
            started,
            ..
        } = self.state
            && running == pid
        {
            tracing::error!(?status, "the child ended");
            self.pause(started.elapsed());
        }
    }
}

/// Port strażnika: gniazdo na `port`, związane od razu albo dopiero, gdy zwolni go ten, kto go
/// trzyma (strażnik sprzed restartu kontenera komórki, po końcu swojego łącza). Każdy inny błąd
/// to koniec.
pub async fn hold(port: u16) -> io::Result<Control> {
    let mut waiting = false;
    loop {
        match crate::server::bind(port) {
            Ok(socket) => {
                let port = crate::server::bound_port(&socket)?;
                tracing::info!(guard_port = port, "holding the port of the guard");
                return Ok(Control::Guard(socket.into()));
            }
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                if !waiting {
                    tracing::warn!(port, %error, "the port of the guard is taken; waiting for it");
                    waiting = true;
                }
                tokio::time::sleep(REBIND).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Nadzoruje `child`, aż przyjdzie SIGTERM albo SIGINT; gniazda `later` ([`hold`]) dokłada mu, gdy
/// przyjdą, a ich błąd kończy nadzorcę. Musi iść w środowisku tokio z sygnałami.
pub async fn supervise(
    child: Child,
    later: impl Future<Output = io::Result<Control>>,
) -> io::Result<()> {
    // Sygnały rejestruje przed pierwszym dzieckiem: SIGCHLD jego końca nie może przepaść.
    let mut children = signal(SignalKind::child())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::pin!(later);
    let mut expected = true;

    let mut slot = Slot::new(child);
    let outcome = loop {
        let wake = match slot.state {
            State::Waiting { until } => Some(until),
            State::Running { .. } => None,
        };
        tokio::select! {
            _ = children.recv() => {
                for (pid, status) in reap()? {
                    slot.ended(pid, status);
                }
            }
            () = tokio::time::sleep_until(wake.unwrap_or_else(tokio::time::Instant::now)), if wake.is_some() => slot.start(),
            sockets = &mut later, if expected => {
                expected = false;
                match sockets {
                    Ok(sockets) => slot.add(sockets),
                    Err(error) => break Err(error),
                }
            }
            _ = terminate.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
        }
    };
    stop(&slot, &mut children).await?;

    outcome
}

/// Dziecko `child` z gniazdem sterującym jako stdin i jawnym środowiskiem, potem jego gniazda.
/// Daje pid i koniec sterujący nadzorcy.
///
/// Gniazdo sterujące przychodzi jako fd 0: std bez `pre_exec` (`unsafe`) przekazuje dziecku tylko
/// deskryptory 0–2, a pozostałe mają `CLOEXEC`. Gniazda nasłuchujące idą już przez gniazdo
/// sterujące.
fn spawn(child: &Child) -> io::Result<(Pid, OwnedFd)> {
    let (control, own) = control::pair()?;
    let process = Command::new(&child.program)
        .args(&child.arguments)
        .env_clear()
        .envs(child.environment.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::from(own))
        .spawn()?;
    let pid = i32::try_from(process.id())
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::other("a child without a pid"))?;

    let sent = child
        .sockets
        .iter()
        .try_for_each(|sockets| control::send(&control, sockets.try_clone()?));
    if let Err(error) = sent {
        // Dziecko bez gniazd nic nie zrobi: zabite, zbierze je `reap`.
        let _ = rustix::process::kill_process(pid, Signal::KILL);
        return Err(error);
    }

    Ok((pid, control))
}

/// Zbiera każde dziecko, które się skończyło.
fn reap() -> io::Result<Vec<(Pid, WaitStatus)>> {
    let mut ended = Vec::new();
    loop {
        match rustix::process::wait(WaitOptions::NOHANG) {
            Ok(Some(pair)) => ended.push(pair),
            Ok(None) | Err(rustix::io::Errno::CHILD) => return Ok(ended),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Kończy dziecko: SIGTERM, a po [`STOP_TIMEOUT`] SIGKILL.
async fn stop(slot: &Slot, children: &mut Signals) -> io::Result<()> {
    tracing::info!("stopping");
    let State::Running { pid, .. } = slot.state else {
        return Ok(());
    };
    // Dziecko, które już się skończyło, nie dostaje sygnału: jego pid mógł przejść na inny proces.
    let gone = || Ok::<_, io::Error>(reap()?.into_iter().any(|(ended, _)| ended == pid));
    if gone()? {
        return Ok(());
    }
    let _ = rustix::process::kill_process(pid, Signal::TERM);
    let deadline = tokio::time::sleep(STOP_TIMEOUT);
    tokio::pin!(deadline);
    let mut killed = false;
    while !gone()? {
        tokio::select! {
            _ = children.recv() => {}
            () = &mut deadline, if !killed => {
                tracing::error!("the child did not stop; killing it");
                let _ = rustix::process::kill_process(pid, Signal::KILL);
                killed = true;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Testy z dziećmi zbierają każde dziecko procesu, więc idą po kolei.
    static CHILDREN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn child(program: &str) -> Child {
        Child {
            program: PathBuf::from(program),
            arguments: Vec::new(),
            environment: Vec::new(),
            sockets: Vec::new(),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// Dziecko, które się nie uruchamia, nie kończy nadzorcy: wraca do niego po przerwie.
    #[test]
    fn a_child_that_does_not_start_does_not_end_the_supervisor() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let supervising = supervise(child("/nonexistent/aura-cell"), std::future::pending());
        let outcome = runtime().block_on(async {
            tokio::time::timeout(Duration::from_millis(500), supervising).await
        });
        assert!(outcome.is_err(), "the supervisor ended: {outcome:?}");
    }

    /// Port strażnika, którego nie da się związać z innego powodu niż zajęty, kończy nadzorcę razem
    /// z dzieckiem.
    #[test]
    fn sockets_that_never_come_end_the_supervisor() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut sleeping = child("sleep");
        sleeping.arguments = vec!["30".into()];
        sleeping.environment = std::env::vars_os().collect();
        let started = Instant::now();
        let outcome = runtime().block_on(supervise(sleeping, async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Err(io::ErrorKind::PermissionDenied.into())
        }));
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(started.elapsed() < STOP_TIMEOUT, "{:?}", started.elapsed());
    }

    /// Zajęty port strażnika nadzorca wiąże, gdy tylko się zwolni.
    #[tokio::test]
    async fn the_port_of_the_guard_is_held_once_it_is_free() {
        let former = crate::server::bind(0).unwrap();
        let port = crate::server::bound_port(&former).unwrap();
        let holding = tokio::spawn(hold(port));
        tokio::time::sleep(REBIND * 3).await;
        assert!(!holding.is_finished());
        drop(former);
        let held = tokio::time::timeout(Duration::from_secs(5), holding)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Control::Guard(socket) = held else {
            panic!("not the socket of the guard");
        };
        assert_eq!(crate::server::bound_port(&socket).unwrap(), port);
    }

    /// `reap` zbiera każde dziecko, które się skończyło (także osierocone, które nadzorca jako
    /// PID 1 dziedziczy), i nie czeka na żywe.
    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "reap, the code under test, waits for both"
    )]
    fn reap_collects_only_the_children_that_ended() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pid = |child: &std::process::Child| Pid::from_raw(child.id() as i32).unwrap();
        let living = Command::new("sleep").arg("30").spawn().unwrap();
        let other = Command::new("true").spawn().unwrap();
        let (living, other) = (pid(&living), pid(&other));

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ended = Vec::new();
        while !ended.contains(&other) {
            ended.extend(reap().unwrap().into_iter().map(|(pid, _)| pid));
            assert!(!ended.contains(&living), "a living child was reaped");
            assert!(Instant::now() < deadline, "the other child is never reaped");
            std::thread::sleep(Duration::from_millis(5));
        }

        rustix::process::kill_process(living, Signal::KILL).unwrap();
        let status = loop {
            if let Some((_, status)) = reap().unwrap().into_iter().find(|(pid, _)| *pid == living) {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the living child is never reaped"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.terminating_signal(), Some(Signal::KILL.as_raw()));
    }

    #[test]
    fn the_pause_doubles_to_its_most_and_comes_back_after_a_minute_of_work() {
        let mut backoff = Backoff::default();
        let quick = Duration::from_millis(10);
        let pauses: Vec<u128> = (0..8).map(|_| backoff.after(quick).as_millis()).collect();
        assert_eq!(pauses, [100, 200, 400, 800, 1600, 3200, 5000, 5000]);

        assert_eq!(backoff.after(BACKOFF_RESET - quick), BACKOFF_MAX);
        assert_eq!(backoff.after(BACKOFF_RESET), BACKOFF_MIN);
        assert_eq!(backoff.after(quick), BACKOFF_MIN * 2);
    }
}
