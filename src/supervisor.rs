//! Nadzorca gniazda komórki: `aura-cell` bez argumentów.
//!
//! Proces najemcy dzieli sieć poda. Gdy komórka pada, port [`crate::PORT`] jest wolny, aż kubelet
//! ją podniesie, i najemca może go zająć i odpowiadać jako aura-cell. Nadzorca wiąże więc port
//! sam ([`crate::server::bind`]) i trzyma go przez całe życie kontenera, a raporty podaje część
//! robocza (`aura-cell serve`), ten sam plik wykonywalny, który dostaje gniazdo jako stdin
//! ([`crate::server::inherited`]). Nadzorca nie obsługuje żadnego połączenia i poza deskryptorem
//! gniazda i `waitpid` nie ma z częścią roboczą żadnego kanału (gniazdo unix w przestrzeni sieci
//! poda widziałby najemca).
//!
//! Część robocza, która się skończy, wraca po przerwie [`Backoff`]: od 100 ms, dwa razy dłuższej
//! z każdą szybką awarią, najwyżej 5 s, i znów 100 ms po minucie pracy. Połączenie, które przyjdzie
//! w przerwie, czeka w kolejce gniazda na nową część roboczą. SIGTERM i SIGINT nadzorca przekazuje
//! części roboczej, czeka na nią najwyżej [`STOP_TIMEOUT`], potem ją zabija i kończy się. Jako
//! PID 1 kontenera zbiera każde dziecko, które się skończy (także osierocone).

use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitOptions, WaitStatus};
use tokio::signal::unix::{SignalKind, signal};

/// Najkrótsza przerwa przed nową częścią roboczą.
pub const BACKOFF_MIN: Duration = Duration::from_millis(100);
/// Najdłuższa przerwa przed nową częścią roboczą.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// Praca części roboczej, po której przerwa wraca do [`BACKOFF_MIN`].
pub const BACKOFF_RESET: Duration = Duration::from_secs(60);
/// Najdłuższe czekanie na część roboczą po SIGTERM, zanim nadzorca ją zabije.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Przerwy przed kolejnymi częściami roboczymi.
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
    /// Przerwa po części roboczej, która pracowała `ran`.
    pub fn after(&mut self, ran: Duration) -> Duration {
        if ran >= BACKOFF_RESET {
            self.next = BACKOFF_MIN;
        }
        let pause = self.next;
        self.next = (self.next * 2).min(BACKOFF_MAX);

        pause
    }
}

/// Nadzoruje części robocze `program serve` na gnieździe `socket`, aż przyjdzie SIGTERM albo
/// SIGINT. Musi iść w środowisku tokio z sygnałami. Port części roboczych to port gniazda.
pub async fn supervise(socket: OwnedFd, program: PathBuf) -> io::Result<()> {
    let port = crate::server::bound_port(&socket)?;
    // Sygnały rejestruje przed pierwszą częścią roboczą: SIGCHLD jej końca nie może przepaść.
    let mut children = signal(SignalKind::child())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let mut backoff = Backoff::default();
    let mut restarts = 0u64;
    loop {
        let started = Instant::now();
        // Część robocza, która nie wystartowała (np. brak procesów albo pamięci na fork), to też
        // koniec części roboczej: nadzorca wraca do niej po przerwie i nie oddaje portu.
        match start(&socket, &program, port).and_then(|worker| pid_of(&worker)) {
            Ok(pid) => {
                tracing::info!(pid = pid.as_raw_nonzero().get(), "worker started");
                let status = loop {
                    tokio::select! {
                        _ = children.recv() => {
                            if let Some(status) = reap(Some(pid))? {
                                break status;
                            }
                        }
                        _ = terminate.recv() => return stop(pid, &mut children).await,
                        _ = interrupt.recv() => return stop(pid, &mut children).await,
                    }
                };
                tracing::error!(?status, "the worker ended");
            }
            Err(error) => tracing::error!(%error, "the worker did not start"),
        }

        restarts += 1;
        let pause = backoff.after(started.elapsed());
        tracing::error!(
            restarts,
            pause_ms = pause.as_millis() as u64,
            "the worker comes back"
        );

        let sleep = tokio::time::sleep(pause);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                _ = children.recv() => {
                    reap(None)?;
                }
                _ = terminate.recv() => return Ok(()),
                _ = interrupt.recv() => return Ok(()),
            }
        }
    }
}

/// Część robocza na gnieździe `socket`: `program serve` z gniazdem jako stdin i z
/// `AURA_CELL_PORT` równym portowi `port`, który gniazdo ma (także gdy nadzorca dostał `0`).
///
/// Nasłuchujące gniazdo przychodzi jako fd 0, jak w inetd w trybie `wait`: std bez `pre_exec`
/// (`unsafe`) przekazuje dziecku tylko deskryptory 0–2, a pozostałe mają `CLOEXEC`. `serve` przyjmuje
/// je tylko jako nasłuchujące gniazdo strumieniowe TCP na porcie komórki
/// ([`crate::server::inherited`]) i nigdy nie wiąże portu sama.
fn start(socket: &OwnedFd, program: &PathBuf, port: u16) -> io::Result<Child> {
    Command::new(program)
        .arg("serve")
        .env("AURA_CELL_PORT", port.to_string())
        .stdin(Stdio::from(socket.try_clone()?))
        .spawn()
}

fn pid_of(child: &Child) -> io::Result<Pid> {
    i32::try_from(child.id())
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::other("a child without a pid"))
}

/// Zbiera każde dziecko, które się skończyło, i daje stan części roboczej `worker`, gdy to ona.
fn reap(worker: Option<Pid>) -> io::Result<Option<WaitStatus>> {
    let mut ended = None;
    loop {
        match rustix::process::wait(WaitOptions::NOHANG) {
            Ok(Some((pid, status))) if Some(pid) == worker => ended = Some(status),
            Ok(Some(_)) => {}
            Ok(None) => return Ok(ended),
            Err(rustix::io::Errno::CHILD) => return Ok(ended),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Kończy część roboczą `worker`: SIGTERM, a po [`STOP_TIMEOUT`] SIGKILL.
async fn stop(worker: Pid, children: &mut tokio::signal::unix::Signal) -> io::Result<()> {
    tracing::info!("stopping");
    let _ = rustix::process::kill_process(worker, Signal::TERM);

    let deadline = tokio::time::sleep(STOP_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        if reap(Some(worker))?.is_some() {
            return Ok(());
        }
        tokio::select! {
            _ = children.recv() => {}
            () = &mut deadline => {
                tracing::error!("the worker did not stop; killing it");
                let _ = rustix::process::kill_process(worker, Signal::KILL);
                while reap(Some(worker))?.is_none() {
                    children.recv().await;
                }
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Testy z dziećmi zbierają każde dziecko procesu, więc idą po kolei.
    static CHILDREN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Część robocza, która się nie uruchamia, nie kończy nadzorcy: wraca do niej po przerwie.
    #[test]
    fn a_worker_that_does_not_start_does_not_end_the_supervisor() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let socket = crate::server::bind(0).unwrap();
        let supervising = supervise(socket.into(), PathBuf::from("/nonexistent/aura-cell"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(500), supervising).await
        });
        assert!(outcome.is_err(), "the supervisor ended: {outcome:?}");
    }

    /// Koniec innego dziecka (np. sieroty, którą nadzorca jako PID 1 dziedziczy) nie jest końcem
    /// części roboczej: `reap` go zbiera, ale zwraca stan dopiero dla niej.
    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "reap, the code under test, waits for both"
    )]
    fn the_end_of_another_child_is_not_the_end_of_the_worker() {
        let _children = CHILDREN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let worker = Command::new("sleep").arg("30").spawn().unwrap();
        let other = Command::new("true").spawn().unwrap();
        let (worker, other) = (pid_of(&worker).unwrap(), pid_of(&other).unwrap());

        let deadline = Instant::now() + Duration::from_secs(5);
        while rustix::process::test_kill_process(other).is_ok() {
            assert!(
                reap(Some(worker)).unwrap().is_none(),
                "the end of another child"
            );
            assert!(Instant::now() < deadline, "the other child is never reaped");
            std::thread::sleep(Duration::from_millis(5));
        }

        rustix::process::kill_process(worker, Signal::KILL).unwrap();
        let status = loop {
            if let Some(status) = reap(Some(worker)).unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the worker is never reaped");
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
