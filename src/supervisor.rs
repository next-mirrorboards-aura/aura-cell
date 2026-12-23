//! Nadzorca komórki: `aura-cell` bez argumentów (tylko Linux).
//!
//! Proces najemcy dzieli sieć poda. Gdy dziecko komórki pada, a jego port byłby wolny, najemca
//! mógłby go zająć i odpowiadać jako komórka, jako strażnik albo jako `serve` na porcie sondy.
//! Nadzorca wiąże więc wszystkie trzy porty sam ([`crate::server::bind`],
//! [`crate::server::bind_probe`]) i trzyma je przez całe życie kontenera. Dzieci to ten sam plik
//! wykonywalny: `aura-cell serve` (raporty i sekrety) i `aura-cell guard` (strażnik). Nadzorca
//! nie obsługuje żadnego połączenia i nie czyta łącza dzieci.
//!
//! Każde dziecko dostaje jako fd 0 swój koniec gniazda sterującego ([`crate::control`]), a przez
//! nie swoje gniazda nasłuchujące i swój koniec łącza `serve` ↔ strażnik. Łącze jest jedno na parę dzieci
//! (generacja): przy starcie dziecka nadzorca zakłada nową parę, daje jeden koniec nowemu
//! dziecku, a drugi działającemu rodzeństwu ([`Control::Relink`]); gdy rodzeństwo nie działa,
//! drugi koniec zamyka, więc nowe dziecko widzi od razu koniec łącza. Nadzorca nie trzyma
//! żadnego końca łącza: śmierć jednego dziecka to od razu koniec pliku u drugiego.
//!
//! Dziecko dostaje środowisko jawną listą ([`Child::environment`]), bez dziedziczenia
//! środowiska nadzorcy. Dziecko, które się skończy (albo nie da się go wystartować lub sterować),
//! wraca po przerwie swojego [`Backoff`]: od 100 ms, dwa razy dłuższej z każdą szybką awarią,
//! najwyżej 5 s, i znów 100 ms po minucie pracy. Drugiego dziecka ani portów restart nie rusza.
//! Połączenie, które przyjdzie w przerwie, czeka w kolejce gniazda na nowe dziecko.
//!
//! SIGTERM i SIGINT: najpierw `serve` (żadnej nowej dostawy sekretów), potem strażnik, każde
//! SIGTERM, a po [`STOP_TIMEOUT`] SIGKILL. Jako PID 1 kontenera nadzorca zbiera każde dziecko,
//! które się skończy (także osierocone).

use std::ffi::OsString;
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

/// Dziecko nadzorcy: program z argumentami, jawne środowisko i porty, które nadzorca dla niego
/// trzyma.
#[derive(Debug)]
pub struct Child {
    /// Nazwa w dzienniku: `serve` albo `guard`.
    pub role: &'static str,
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    /// Całe środowisko dziecka; nic poza tą listą nie przechodzi.
    pub environment: Vec<(OsString, OsString)>,
    /// Nasłuchujące gniazda dziecka w jego kolejności: strażnik ma jedno, `serve` gniazdo komórki
    /// i gniazdo sondy.
    pub listeners: Vec<OwnedFd>,
}

/// Dziecko i jego stan.
#[derive(Debug)]
struct Slot {
    child: Child,
    backoff: Backoff,
    restarts: u64,
    state: State,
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

    fn pid(&self) -> Option<Pid> {
        match self.state {
            State::Running { pid, .. } => Some(pid),
            State::Waiting { .. } => None,
        }
    }

    /// Uruchamia dziecko z końcem łącza `link` generacji `generation`. Dziecko, którego nie da się
    /// wystartować ani sterować, idzie w przerwę, jak to, które się skończyło.
    fn start(&mut self, generation: u64, link: OwnedFd) {
        match spawn(&self.child, generation, link) {
            Ok((pid, control)) => {
                tracing::info!(
                    role = self.child.role,
                    pid = pid.as_raw_nonzero().get(),
                    generation,
                    "child started"
                );
                self.state = State::Running {
                    pid,
                    control,
                    started: Instant::now(),
                };
            }
            Err(error) => {
                tracing::error!(role = self.child.role, %error, "the child did not start");
                self.pause(Duration::ZERO);
            }
        }
    }

    /// Przerwa po dziecku, które pracowało `ran`.
    fn pause(&mut self, ran: Duration) {
        self.restarts += 1;
        let pause = self.backoff.after(ran);
        tracing::error!(
            role = self.child.role,
            restarts = self.restarts,
            pause_ms = pause.as_millis() as u64,
            "the child comes back"
        );
        self.state = State::Waiting {
            until: tokio::time::Instant::now() + pause,
        };
    }

    /// Daje działającemu dziecku nowy koniec łącza. Dziecko, które go nie przyjmie (nie czyta
    /// gniazda sterującego), nadzorca zabija: wróci po przerwie z nowym łączem.
    fn relink(&mut self, generation: u64, link: OwnedFd) {
        let State::Running { pid, control, .. } = &self.state else {
            return;
        };
        if let Err(error) = control::send(control, Control::Relink { generation, link }) {
            tracing::error!(role = self.child.role, %error, "the child takes no new link; killing it");
            let _ = rustix::process::kill_process(*pid, Signal::KILL);
        }
    }

    /// Dziecko `pid` się skończyło ze stanem `status`: przerwa. `false`, gdy to nie to dziecko.
    fn ended(&mut self, pid: Pid, status: WaitStatus) -> bool {
        let State::Running {
            pid: running,
            started,
            ..
        } = self.state
        else {
            return false;
        };
        if running != pid {
            return false;
        }
        tracing::error!(role = self.child.role, ?status, "the child ended");
        self.pause(started.elapsed());
        true
    }
}

/// Nadzoruje dzieci `serve` i `guard`, aż przyjdzie SIGTERM albo SIGINT. Musi iść w środowisku
/// tokio z sygnałami.
pub async fn supervise(serve: Child, guard: Child) -> io::Result<()> {
    // Sygnały rejestruje przed pierwszym dzieckiem: SIGCHLD jego końca nie może przepaść.
    let mut children = signal(SignalKind::child())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let mut slots = [Slot::new(serve), Slot::new(guard)];
    let mut generation = 0u64;

    // Pierwsza para: oboje dzieci z jednym łączem.
    generation += 1;
    let (first, second) = control::pair()?;
    slots[0].start(generation, first);
    slots[1].start(generation, second);

    loop {
        let wake = slots
            .iter()
            .filter_map(|slot| match slot.state {
                State::Waiting { until } => Some(until),
                State::Running { .. } => None,
            })
            .min();
        tokio::select! {
            _ = children.recv() => {
                for (pid, status) in reap()? {
                    for slot in &mut slots {
                        if slot.ended(pid, status) {
                            break;
                        }
                    }
                }
            }
            () = tokio::time::sleep_until(wake.unwrap_or_else(tokio::time::Instant::now)), if wake.is_some() => {
                let now = tokio::time::Instant::now();
                for index in 0..slots.len() {
                    if matches!(slots[index].state, State::Waiting { until } if until <= now) {
                        generation += 1;
                        // Para łącza: nowy koniec dla dziecka, drugi dla rodzeństwa albo zamknięty.
                        let (own, other) = match control::pair() {
                            Ok(pair) => pair,
                            Err(error) => {
                                tracing::error!(%error, "no link for the child");
                                slots[index].pause(Duration::ZERO);
                                continue;
                            }
                        };
                        slots[index].start(generation, own);
                        if slots[index].pid().is_some() {
                            slots[1 - index].relink(generation, other);
                        }
                    }
                }
            }
            _ = terminate.recv() => return stop(&mut slots, &mut children).await,
            _ = interrupt.recv() => return stop(&mut slots, &mut children).await,
        }
    }
}

/// Dziecko `child` z gniazdem sterującym jako stdin i jawnym środowiskiem, potem
/// [`Control::Start`] z jego listenerem i końcem łącza `link`. Daje pid i koniec sterujący
/// nadzorcy.
///
/// Gniazdo sterujące przychodzi jako fd 0: std bez `pre_exec` (`unsafe`) przekazuje dziecku tylko
/// deskryptory 0–2, a pozostałe mają `CLOEXEC`. Listener i łącze idą już przez gniazdo sterujące.
fn spawn(child: &Child, generation: u64, link: OwnedFd) -> io::Result<(Pid, OwnedFd)> {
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

    let start = Control::Start {
        generation,
        listeners: child
            .listeners
            .iter()
            .map(OwnedFd::try_clone)
            .collect::<io::Result<_>>()?,
        link,
    };
    if let Err(error) = control::send(&control, start) {
        // Dziecko bez listenera nic nie zrobi: zabite, zbierze je `reap`.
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

/// Kończy dzieci po kolei: `serve`, potem strażnik; każde SIGTERM, a po [`STOP_TIMEOUT`] SIGKILL.
async fn stop(slots: &mut [Slot; 2], children: &mut Signals) -> io::Result<()> {
    tracing::info!("stopping");
    // Dziecko zebrane w czasie zatrzymywania poprzedniego nie dostaje już sygnału: jego pid mógł
    // przejść na inny proces.
    let mut gone = Vec::new();
    for slot in slots.iter_mut() {
        let Some(pid) = slot.pid() else {
            continue;
        };
        gone.extend(reap()?.into_iter().map(|(ended, _)| ended));
        if gone.contains(&pid) {
            continue;
        }
        let _ = rustix::process::kill_process(pid, Signal::TERM);
        let deadline = tokio::time::sleep(STOP_TIMEOUT);
        tokio::pin!(deadline);
        let mut killed = false;
        loop {
            gone.extend(reap()?.into_iter().map(|(ended, _)| ended));
            if gone.contains(&pid) {
                break;
            }
            tokio::select! {
                _ = children.recv() => {}
                () = &mut deadline, if !killed => {
                    tracing::error!(role = slot.child.role, "the child did not stop; killing it");
                    let _ = rustix::process::kill_process(pid, Signal::KILL);
                    killed = true;
                }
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

    fn child(role: &'static str, program: &str) -> Child {
        Child {
            role,
            program: PathBuf::from(program),
            arguments: Vec::new(),
            environment: Vec::new(),
            listeners: vec![crate::server::bind(0).unwrap().into()],
        }
    }

    /// Dziecko, które się nie uruchamia, nie kończy nadzorcy: wraca do niego po przerwie.
    #[test]
    fn a_child_that_does_not_start_does_not_end_the_supervisor() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let supervising = supervise(
            child("serve", "/nonexistent/aura-cell"),
            child("guard", "/nonexistent/aura-cell"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(500), supervising).await
        });
        assert!(outcome.is_err(), "the supervisor ended: {outcome:?}");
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
