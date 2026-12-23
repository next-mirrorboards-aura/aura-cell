//! Łącze ze strażnikiem po stronie `serve` (tylko Linux).
//!
//! `serve` dostaje od nadzorcy koniec łącza każdej generacji ([`crate::control`]) i podaje go
//! [`GuardLink::relink`]. Ramki strażnika ([`crate::link`]) czyta wątek z blokującym `recv`
//! (rejestracja deskryptora w tokio wymaga `unsafe`): [`Ready`] trafia do stanu
//! ([`GuardLink::state`]), a [`Answer`] do dostawy o tym samym id. Koniec łącza (strażnik padł)
//! to od razu stan bez strażnika i koniec każdej dostawy w locie.
//!
//! Dostawy idą po jednej ([`GuardLink::deliver`]). Wynik jest jeden z trzech: odpowiedź strażnika,
//! [`LinkFailure::NoGuard`] (ramka nie wyszła: nie ma łącza albo strażnik nie odbiera) albo
//! [`LinkFailure::Unknown`] (ramka wyszła, a odpowiedź nie przyszła w [`ANSWER_TIMEOUT`] albo
//! łącze się skończyło). Przy nieznanym wyniku nadawca sprawdza stan komórki i dowód trzymania
//! klucza (M2 i M5 przeglądu planu S4).

use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::net::{RecvFlags, SendFlags, Shutdown};
use thiserror::Error;
use tokio::sync::{oneshot, watch};

use crate::link::{self, Answer, Deliver, FrameId, MAX_FRAME, Outcome, Ready, ToGuard, ToServe};

/// Najdłuższe czekanie na odpowiedź strażnika na dostawę.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// Łącze bieżącej generacji i ostatni stan, który strażnik na nim wypchnął.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    /// Generacja łącza od nadzorcy.
    pub generation: u64,
    /// Ostatni [`Ready`] strażnika tej generacji; `None`, zanim go wypchnął.
    pub ready: Option<Ready>,
}

/// Dostawa bez odpowiedzi strażnika.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LinkFailure {
    /// Ramka nie wyszła: nie ma łącza albo strażnik nie odbiera.
    #[error("no guard takes the delivery")]
    NoGuard,
    /// Ramka wyszła, a odpowiedź nie przyszła: strażnik mógł klucz przyjąć albo nie.
    #[error("the guard did not answer; the outcome is unknown")]
    Unknown,
}

type Pending = Arc<Mutex<HashMap<FrameId, oneshot::Sender<Outcome>>>>;

#[derive(Debug)]
struct Current {
    generation: u64,
    link: Arc<OwnedFd>,
    pending: Pending,
}

/// Łącze `serve` ze strażnikiem przez kolejne generacje.
#[derive(Debug)]
pub struct GuardLink {
    current: Mutex<Option<Current>>,
    state: watch::Sender<Option<Linked>>,
    asking: tokio::sync::Mutex<()>,
}

impl Default for GuardLink {
    fn default() -> GuardLink {
        GuardLink {
            current: Mutex::new(None),
            state: watch::Sender::new(None),
            asking: tokio::sync::Mutex::new(()),
        }
    }
}

impl GuardLink {
    /// Stan łącza: `None` bez strażnika.
    pub fn state(&self) -> watch::Receiver<Option<Linked>> {
        self.state.subscribe()
    }

    /// Łącze generacji `generation`: zastępuje poprzednie (to zamyka i kończy jego dostawy).
    pub fn relink(self: &Arc<Self>, generation: u64, link: OwnedFd) -> io::Result<()> {
        let link = Arc::new(link);
        let pending = Pending::default();
        let previous = self
            .current
            .lock()
            .expect("the link lock is not poisoned")
            .replace(Current {
                generation,
                link: Arc::clone(&link),
                pending: Arc::clone(&pending),
            });
        if let Some(previous) = previous {
            // Budzi wątek starego łącza, jeśli strażnik po drugiej stronie jeszcze go trzyma.
            let _ = rustix::net::shutdown(&*previous.link, Shutdown::Both);
        }
        self.state.send_replace(Some(Linked {
            generation,
            ready: None,
        }));

        let this = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("link-{generation}"))
            .spawn(move || this.read(generation, &link, &pending))?;
        Ok(())
    }

    /// Czyta ramki łącza `generation` do jego końca.
    fn read(&self, generation: u64, link: &OwnedFd, pending: &Pending) {
        let mut buffer = [0; MAX_FRAME];
        loop {
            let length = match rustix::net::recv(link, &mut buffer, RecvFlags::TRUNC) {
                Ok((_, 0)) => break,
                Ok((_, length)) => length,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    tracing::error!(generation, %error, "the link to the guard");
                    break;
                }
            };
            // `MSG_TRUNC` daje pełną długość ramki: dłuższa niż bufor przyszła ucięta.
            let frame = match buffer.get(..length) {
                Some(frame) => link::decode_to_serve(frame),
                None => Err(link::LinkError::TooLong(length)),
            };
            match frame {
                Ok(ToServe::Answer(Answer { id, outcome })) => {
                    let waiting = pending
                        .lock()
                        .expect("the pending lock is not poisoned")
                        .remove(&id);
                    match waiting {
                        Some(waiting) => {
                            let _ = waiting.send(outcome);
                        }
                        None => tracing::warn!(generation, "an answer to no delivery"),
                    }
                }
                Ok(ToServe::Ready(ready)) => {
                    self.state.send_if_modified(|state| match state {
                        Some(linked) if linked.generation == generation => {
                            linked.ready = Some(*ready);
                            true
                        }
                        _ => false,
                    });
                }
                Err(error) => tracing::error!(generation, %error, "a frame from the guard"),
            }
        }

        tracing::info!(generation, "the link to the guard ended");
        let mut current = self.current.lock().expect("the link lock is not poisoned");
        if current
            .as_ref()
            .is_some_and(|current| current.generation == generation)
        {
            *current = None;
            self.state.send_replace(None);
        }
        // Dostawy w locie kończą się wynikiem nieznanym.
        pending
            .lock()
            .expect("the pending lock is not poisoned")
            .clear();
    }

    /// Podaje strażnikowi generacji `generation` dostawę `deliver` (jej id nadaje łącze) i czeka
    /// na odpowiedź. Strażnik innej generacji jej nie dostaje: klucz oferty żyje tyle co jeden
    /// proces strażnika (AF-Q282), więc pakiet otwarty dla poprzedniego nie trafia do nowego.
    pub async fn deliver(
        &self,
        generation: u64,
        mut deliver: Deliver,
    ) -> Result<Outcome, LinkFailure> {
        let _asking = self.asking.lock().await;
        let (link, pending) = {
            let current = self.current.lock().expect("the link lock is not poisoned");
            let current = current
                .as_ref()
                .filter(|current| current.generation == generation)
                .ok_or(LinkFailure::NoGuard)?;
            (Arc::clone(&current.link), Arc::clone(&current.pending))
        };

        deliver.id = FrameId::random();
        let id = deliver.id;
        let (answer, answered) = oneshot::channel();
        pending
            .lock()
            .expect("the pending lock is not poisoned")
            .insert(id, answer);
        let frame = link::encode_to_guard(&ToGuard::Deliver(deliver));
        let sent = rustix::net::send(&*link, &frame, SendFlags::DONTWAIT | SendFlags::NOSIGNAL);
        let whole = frame.len();
        drop(frame);
        let forget = || {
            pending
                .lock()
                .expect("the pending lock is not poisoned")
                .remove(&id);
        };
        match sent {
            Ok(length) if length == whole => {}
            Ok(_) | Err(_) => {
                forget();
                return Err(LinkFailure::NoGuard);
            }
        }

        match tokio::time::timeout(ANSWER_TIMEOUT, answered).await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(_)) => Err(LinkFailure::Unknown),
            Err(_) => {
                forget();
                Err(LinkFailure::Unknown)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use aura_chain_sdk::cell::lease::Lease;

    use crate::link::{GuardStage, RefusalCode};
    use crate::secrets::tests::{echo, sender};

    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

    fn deliver() -> Deliver {
        Deliver {
            id: FrameId([0; 16]),
            key: Box::new(Zeroizing::new([0x5e; 32])),
            epoch: 1,
            issued_at: 1_766_300_000,
            min_height: 5,
            config_hash: [4; 32],
            sender: sender(),
            hpke: [0x4b; 32],
            checkpoint: crate::secrets::tests::fresh(),
            service: echo(),
            lease: Lease::parse(LEASE).unwrap(),
        }
    }

    fn ready(stage: GuardStage) -> Ready {
        Ready {
            stage,
            service: echo(),
            config_hash: [4; 32],
            lease: Lease::parse(LEASE).unwrap(),
            sender: sender(),
            epoch: 1,
        }
    }

    /// Atrapa strażnika na końcu `guard`: wypycha `Ready`, a na każdą dostawę odpowiada wynikiem
    /// z `answer` (dla `None` milczy), z id z `answer_id` (domyślnie id dostawy).
    fn guard(
        guard: OwnedFd,
        answer: impl Fn(&Deliver) -> Option<Outcome> + Send + 'static,
        answer_id: Option<FrameId>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let frame = link::encode_to_serve(&ToServe::Ready(Box::new(ready(
                GuardStage::AwaitingSecrets,
            ))));
            rustix::net::send(&guard, &frame, SendFlags::empty()).unwrap();
            let mut buffer = [0; MAX_FRAME];
            while let Ok((_, length)) = rustix::net::recv(&guard, &mut buffer, RecvFlags::empty())
                && length > 0
            {
                let ToGuard::Deliver(deliver) = link::decode_to_guard(&buffer[..length]).unwrap();
                if let Some(outcome) = answer(&deliver) {
                    let frame = link::encode_to_serve(&ToServe::Answer(Answer {
                        id: answer_id.unwrap_or(deliver.id),
                        outcome,
                    }));
                    rustix::net::send(&guard, &frame, SendFlags::empty()).unwrap();
                }
            }
        })
    }

    async fn ready_of(state: &mut watch::Receiver<Option<Linked>>, generation: u64) -> Ready {
        let linked = state
            .wait_for(|linked| {
                linked
                    .as_ref()
                    .is_some_and(|linked| linked.generation == generation && linked.ready.is_some())
            })
            .await
            .unwrap()
            .clone()
            .unwrap();
        linked.ready.unwrap()
    }

    /// Strażnik wypycha swój stan, odpowiada na dostawę z jej id, a dostawa niesie cały odbiorcę.
    #[tokio::test]
    async fn a_delivery_gets_the_answer_of_the_guard() {
        let link = Arc::new(GuardLink::default());
        let mut state = link.state();
        assert_eq!(*state.borrow(), None);
        assert_eq!(link.deliver(1, deliver()).await, Err(LinkFailure::NoGuard));

        let (serve, other) = crate::control::pair().unwrap();
        let answering = guard(
            other,
            |deliver| {
                assert_eq!(**deliver.key, [0x5e; 32]);
                assert_eq!(deliver.service, echo());
                Some(Outcome::Accepted { held: [3; 32] })
            },
            None,
        );
        link.relink(1, serve).unwrap();
        assert_eq!(
            ready_of(&mut state, 1).await.stage,
            GuardStage::AwaitingSecrets
        );
        assert_eq!(
            link.deliver(1, deliver()).await,
            Ok(Outcome::Accepted { held: [3; 32] })
        );

        // Atrapa, która padła na sprawdzeniu dostawy, nie odpowiedziałaby wcale.
        assert!(!answering.is_finished());
    }

    /// Odmowa strażnika przechodzi z kodem, a odpowiedź z innym id (spóźniona, sprzed restartu)
    /// nie kończy dostawy: wynik jest nieznany po terminie.
    #[tokio::test(start_paused = true)]
    async fn an_answer_to_another_delivery_leaves_the_outcome_unknown() {
        let link = Arc::new(GuardLink::default());
        let (serve, other) = crate::control::pair().unwrap();
        let _answering = guard(
            other,
            |_| {
                Some(Outcome::Refused {
                    code: RefusalCode::KeyHeld,
                    text: "serving".to_owned(),
                })
            },
            Some(FrameId([7; 16])),
        );
        link.relink(1, serve).unwrap();
        assert_eq!(link.deliver(1, deliver()).await, Err(LinkFailure::Unknown));
    }

    /// Strażnik, który padnie w trakcie dostawy, kończy ją od razu wynikiem nieznanym, a stan
    /// mówi, że strażnika nie ma, aż przyjdzie łącze nowej generacji.
    #[tokio::test]
    async fn the_end_of_the_guard_ends_its_deliveries_and_its_state() {
        let link = Arc::new(GuardLink::default());
        let mut state = link.state();
        let (serve, other) = crate::control::pair().unwrap();
        // Strażnik wypycha stan, bierze dostawę i kończy się bez odpowiedzi.
        let dying = std::thread::spawn(move || {
            let frame =
                link::encode_to_serve(&ToServe::Ready(Box::new(ready(GuardStage::Starting))));
            rustix::net::send(&other, &frame, SendFlags::empty()).unwrap();
            let mut buffer = [0; MAX_FRAME];
            rustix::net::recv(&other, &mut buffer, RecvFlags::empty()).unwrap();
        });
        link.relink(1, serve).unwrap();
        ready_of(&mut state, 1).await;

        let started = tokio::time::Instant::now();
        assert_eq!(link.deliver(1, deliver()).await, Err(LinkFailure::Unknown));
        assert!(
            started.elapsed() < ANSWER_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
        dying.join().unwrap();
        state.wait_for(Option::is_none).await.unwrap();
        assert_eq!(link.deliver(1, deliver()).await, Err(LinkFailure::NoGuard));

        // Nowe łącze: nowa generacja, która nie bierze dostawy poprzedniej.
        let (serve, other) = crate::control::pair().unwrap();
        let _answering = guard(other, |_| Some(Outcome::Accepted { held: [3; 32] }), None);
        link.relink(2, serve).unwrap();
        ready_of(&mut state, 2).await;
        assert_eq!(link.deliver(1, deliver()).await, Err(LinkFailure::NoGuard));
        assert_eq!(
            link.deliver(2, deliver()).await,
            Ok(Outcome::Accepted { held: [3; 32] })
        );
    }

    /// Nowe łącze zamyka stare: dostawa w locie na starym kończy się od razu wynikiem nieznanym,
    /// a późny stan ze starego łącza nie nadpisuje nowej generacji.
    #[tokio::test]
    async fn a_new_link_ends_the_old_one() {
        let link = Arc::new(GuardLink::default());
        let mut state = link.state();
        let (serve, old) = crate::control::pair().unwrap();
        link.relink(1, serve).unwrap();
        let delivering = {
            let link = Arc::clone(&link);
            tokio::spawn(async move { link.deliver(1, deliver()).await })
        };
        let mut buffer = [0; MAX_FRAME];
        let old = tokio::task::spawn_blocking(move || {
            rustix::net::recv(&old, &mut buffer, RecvFlags::empty()).unwrap();
            old
        })
        .await
        .unwrap();

        let started = tokio::time::Instant::now();
        let (serve, _new) = crate::control::pair().unwrap();
        link.relink(2, serve).unwrap();
        assert_eq!(delivering.await.unwrap(), Err(LinkFailure::Unknown));
        assert!(
            started.elapsed() < ANSWER_TIMEOUT,
            "{:?}",
            started.elapsed()
        );

        // Stary koniec: odczyt po zamknięciu przez `serve` to koniec, zapis już nie dochodzi.
        let frame = link::encode_to_serve(&ToServe::Ready(Box::new(ready(GuardStage::Serving))));
        let _ = rustix::net::send(&old, &frame, SendFlags::NOSIGNAL);
        tokio::task::yield_now().await;
        assert_eq!(
            *state.borrow_and_update(),
            Some(Linked {
                generation: 2,
                ready: None
            })
        );
    }

    /// Ramka strażnika spoza formy trafia do dziennika i nie zmienia stanu ani nie kończy łącza.
    #[tokio::test]
    async fn a_frame_out_of_its_form_changes_nothing() {
        let link = Arc::new(GuardLink::default());
        let mut state = link.state();
        let (serve, other) = crate::control::pair().unwrap();
        link.relink(3, serve).unwrap();
        for frame in [&[9, 9][..], &[0; MAX_FRAME + 1][..]] {
            rustix::net::send(&other, frame, SendFlags::empty()).unwrap();
        }
        let frame = link::encode_to_serve(&ToServe::Ready(Box::new(ready(GuardStage::Serving))));
        rustix::net::send(&other, &frame, SendFlags::empty()).unwrap();
        assert_eq!(ready_of(&mut state, 3).await.stage, GuardStage::Serving);
    }
}
