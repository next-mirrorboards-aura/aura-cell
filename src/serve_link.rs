//! Łącze z `serve` po stronie strażnika (tylko Linux): lustro [`crate::guard_link`].
//!
//! Strażnik łączy się z `serve` sam ([`crate::handover::follow`]) i każde połączenie prowadzi do
//! końca w [`ServeLink::follow`]. Na każde łącze od razu idzie jego stan ([`Ready`]: stan strażnika
//! i adresat pakietu, [`Addressee`]), a potem każda zmiana stanu ([`ServeLink::push`]). Ramki
//! `serve` czyta wątek z blokującym `recv`, tak jak po drugiej stronie: [`Deliver`] staje się
//! dostawą życia strażnika ([`Delivery`]), a jej wynik wraca tym samym łączem jako [`Answer`]
//! z id dostawy. Dostawy idą po jednej: następną ramkę wątek czyta dopiero po wyniku.
//!
//! Powód stanu zostaje w dzienniku strażnika; łącze niesie sam stan (N2 przeglądu planu S4).

use std::io;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use aura_chain_sdk::cell::report_data::{Service, ServiceError};
use aura_chain_sdk::secrets::{DeliveredKey, OpenedFor, Terms};
use aura_guard::life::{Accepted, Addressee, Delivery, DeliveryRefused};
use aura_guard::stage::Stage;
use rustix::net::{RecvFlags, SendFlags};
use tokio::sync::{mpsc, oneshot, watch};

use crate::link::{
    self, Answer, Deliver, GuardStage, MAX_FRAME, Outcome, Ready, RefusalCode, ToGuard, ToServe,
};

/// Łącze strażnika z `serve` przez kolejne połączenia.
#[derive(Debug)]
pub struct ServeLink {
    current: Mutex<Option<Arc<OwnedFd>>>,
    stage: watch::Receiver<Stage>,
    addressee: Addressee,
    service: Service,
    deliveries: mpsc::Sender<Delivery>,
}

impl ServeLink {
    /// Łącze strażnika adresata `addressee` w stanie `stage`, które podaje dostawy do
    /// `deliveries`. Nazwa usługi adresata musi być nazwą usługi (FW-101): bez tego `serve` nie
    /// złożyłby odbiorcy pakietu.
    pub fn new(
        addressee: Addressee,
        stage: watch::Receiver<Stage>,
        deliveries: mpsc::Sender<Delivery>,
    ) -> Result<Arc<ServeLink>, ServiceError> {
        Ok(Arc::new(ServeLink {
            current: Mutex::new(None),
            stage,
            service: Service::parse(&addressee.service)?,
            addressee,
            deliveries,
        }))
    }

    /// Prowadzi łącze `link` do jego końca: od razu podaje na nim bieżący stan, a potem czyta
    /// dostawy. Wołane po kolei, z jednego wątku.
    pub fn follow(&self, link: OwnedFd) {
        let link = Arc::new(link);
        {
            let mut current = self.current.lock().expect("the link lock is not poisoned");
            *current = Some(Arc::clone(&link));
            self.send_ready(current.as_deref());
        }
        self.read(&link);
        tracing::info!("the link to serve ended");
        *self.current.lock().expect("the link lock is not poisoned") = None;
    }

    /// Wypycha każdą zmianę stanu strażnika na bieżące łącze, aż stan zniknie (koniec życia
    /// strażnika).
    pub async fn push(self: Arc<Self>) {
        let mut stage = self.stage.clone();
        while stage.changed().await.is_ok() {
            let current = self.current.lock().expect("the link lock is not poisoned");
            self.send_ready(current.as_deref());
        }
    }

    /// Stan z adresatem w ramce [`Ready`].
    fn ready(&self) -> Ready {
        let stage = match &*self.stage.borrow() {
            Stage::AwaitingSecrets => GuardStage::AwaitingSecrets,
            Stage::Starting { .. } => GuardStage::Starting,
            Stage::Serving { .. } => GuardStage::Serving,
            Stage::Unbound { .. } => GuardStage::Unbound,
            Stage::Refusing { .. } => GuardStage::Refusing,
        };
        Ready {
            stage,
            service: self.service.clone(),
            config_hash: self.addressee.config,
            lease: self.addressee.lease.clone(),
            sender: self.addressee.sender,
            epoch: self.addressee.epoch,
        }
    }

    /// Bieżący stan na łącze `current`; wołane pod blokadą łącza, więc ostatnia ramka na łączu
    /// zawsze niesie najnowszy stan.
    fn send_ready(&self, current: Option<&OwnedFd>) {
        let Some(link) = current else {
            return;
        };
        let frame = link::encode_to_serve(&ToServe::Ready(Box::new(self.ready())));
        if let Err(error) = send(link, &frame) {
            tracing::warn!(%error, "the state to serve");
        }
    }

    /// Czyta dostawy łącza `link` do jego końca.
    fn read(&self, link: &OwnedFd) {
        let mut buffer = zeroize::Zeroizing::new([0; MAX_FRAME]);
        loop {
            let length = match rustix::net::recv(link, &mut *buffer, RecvFlags::TRUNC) {
                Ok((_, 0)) => break,
                Ok((_, length)) => length,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    tracing::error!(%error, "the link to serve");
                    break;
                }
            };
            // `MSG_TRUNC` daje pełną długość ramki: dłuższa niż bufor przyszła ucięta.
            let frame = match buffer.get(..length) {
                Some(frame) => link::decode_to_guard(frame),
                None => Err(link::LinkError::TooLong(length)),
            };
            match frame {
                Ok(ToGuard::Deliver(deliver)) => {
                    let id = deliver.id;
                    let Some(outcome) = self.deliver(deliver) else {
                        break;
                    };
                    let frame = link::encode_to_serve(&ToServe::Answer(Answer { id, outcome }));
                    if let Err(error) = send(link, &frame) {
                        tracing::warn!(%error, "the answer to serve");
                    }
                }
                Err(error) => tracing::error!(%error, "a frame from serve"),
            }
        }
    }

    /// Podaje dostawę życiu strażnika i czeka na wynik; `None`, gdy życie strażnika się
    /// skończyło.
    fn deliver(&self, deliver: Deliver) -> Option<Outcome> {
        let Deliver {
            id: _,
            key,
            epoch,
            issued_at,
            min_height,
            config_hash,
            sender,
            hpke,
            checkpoint,
            service,
            lease,
        } = deliver;
        let (answer, answered) = oneshot::channel();
        let delivery = Delivery {
            key: DeliveredKey {
                key,
                checkpoint,
                terms: Terms {
                    epoch,
                    issued_at,
                    min_height,
                    config: config_hash,
                },
                opened_for: OpenedFor {
                    lease,
                    service,
                    sender,
                },
            },
            hpke,
            answer,
        };
        if self.deliveries.blocking_send(delivery).is_err() {
            tracing::error!("the life of the guard ended before a delivery");
            return None;
        }
        let Ok(answered) = answered.blocking_recv() else {
            tracing::error!("the life of the guard dropped a delivery");
            return None;
        };
        Some(outcome(answered))
    }
}

/// Wynik dostawy u strażnika w ramce [`Answer`].
fn outcome(answered: Result<Accepted, DeliveryRefused>) -> Outcome {
    match answered {
        Ok(Accepted::Now { held }) => Outcome::Accepted { held },
        Ok(Accepted::AlreadyHeld { held }) => Outcome::AlreadyHeld { held },
        Err(refused) => Outcome::Refused {
            code: match refused {
                DeliveryRefused::NotForThisGuard { .. } => RefusalCode::NotForThisGuard,
                DeliveryRefused::IssuedLater { .. } => RefusalCode::IssuedLater,
                DeliveryRefused::KeyHeld { .. } => RefusalCode::KeyHeld,
            },
            text: refused.to_string(),
        },
    }
}

/// Cała ramka na łącze albo błąd.
fn send(link: &OwnedFd, frame: &[u8]) -> io::Result<()> {
    let sent = rustix::net::send(link, frame, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?;
    if sent == frame.len() {
        Ok(())
    } else {
        Err(io::Error::other("a frame sent in part"))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use aura_chain_sdk::cell::lease::Lease;
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    use zeroize::Zeroizing;

    use super::*;
    use crate::link::FrameId;
    use crate::secrets::tests::{echo, sender};

    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

    fn addressee() -> Addressee {
        Addressee {
            lease: Lease::parse(LEASE).unwrap(),
            service: "mania/echo".to_owned(),
            epoch: 3,
            config: [4; 32],
            sender: sender(),
        }
    }

    fn pair() -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    /// Następna ramka od strażnika, najwyżej po sekundzie.
    fn next(end: &OwnedFd) -> ToServe {
        rustix::net::sockopt::set_socket_timeout(
            end,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_secs(1)),
        )
        .unwrap();
        let mut buffer = [0; MAX_FRAME];
        let (_, length) = rustix::net::recv(end, &mut buffer, RecvFlags::empty()).unwrap();
        link::decode_to_serve(&buffer[..length]).unwrap()
    }

    fn ready(stage: GuardStage) -> ToServe {
        ToServe::Ready(Box::new(Ready {
            stage,
            service: echo(),
            config_hash: [4; 32],
            lease: Lease::parse(LEASE).unwrap(),
            sender: sender(),
            epoch: 3,
        }))
    }

    fn deliver(id: u8) -> Vec<u8> {
        link::encode_to_guard(&ToGuard::Deliver(Deliver {
            id: FrameId([id; 16]),
            key: Box::new(Zeroizing::new([0x5e; 32])),
            epoch: 3,
            issued_at: 1_766_300_000,
            min_height: 42,
            config_hash: [4; 32],
            sender: sender(),
            hpke: [0x4b; 32],
            checkpoint: crate::secrets::tests::fresh(),
            service: echo(),
            lease: Lease::parse(LEASE).unwrap(),
        }))
        .to_vec()
    }

    /// Prowadzi łącze w swoim wątku, jak strażnik.
    fn follow(link: &Arc<ServeLink>, end: OwnedFd) -> std::thread::JoinHandle<()> {
        let link = Arc::clone(link);
        std::thread::spawn(move || link.follow(end))
    }

    /// Nowe łącze dostaje od razu bieżący stan z adresatem, a każda zmiana stanu idzie na
    /// bieżące łącze; bez łącza zmiana nie ginie, bo następne zaczyna od bieżącego stanu.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_link_gets_the_state_and_each_change_of_it() {
        let (stage, stages) = watch::channel(Stage::AwaitingSecrets);
        let (deliveries, _taken) = mpsc::channel(1);
        let link = ServeLink::new(addressee(), stages, deliveries).unwrap();
        tokio::spawn(Arc::clone(&link).push());

        let (first, guard_end) = pair();
        let following = follow(&link, guard_end);
        assert_eq!(next(&first), ready(GuardStage::AwaitingSecrets));
        stage.send_replace(Stage::Starting {
            reason: "no header".to_owned(),
        });
        tokio::task::yield_now().await;
        assert_eq!(next(&first), ready(GuardStage::Starting));

        // Koniec `serve` kończy łącze; stan zmienia się, zanim przyjdzie następne.
        drop(first);
        following.join().unwrap();
        stage.send_replace(Stage::Unbound {
            reason: "moved".to_owned(),
            sequence: 2,
        });
        tokio::task::yield_now().await;

        let (second, guard_end) = pair();
        follow(&link, guard_end);
        assert_eq!(next(&second), ready(GuardStage::Unbound));
        stage.send_replace(Stage::Refusing {
            reason: "broken".to_owned(),
        });
        // Zmiana sprzed łącza bywa wypchnięta dopiero na nie: ten sam stan idzie wtedy drugi raz.
        let mut state = next(&second);
        if state == ready(GuardStage::Unbound) {
            state = next(&second);
        }
        assert_eq!(state, ready(GuardStage::Refusing));
    }

    /// Dostawa z łącza trafia do życia strażnika z kluczem, warunkami i odbiorcą, a wynik wraca
    /// z id dostawy; każda odmowa ma swój kod i tekst.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_delivery_reaches_the_guard_and_its_outcome_comes_back() {
        let (_stage, stages) = watch::channel(Stage::AwaitingSecrets);
        let (deliveries, mut taken) = mpsc::channel(1);
        let link = ServeLink::new(addressee(), stages, deliveries).unwrap();
        let (serve_end, guard_end) = pair();
        follow(&link, guard_end);
        assert_eq!(next(&serve_end), ready(GuardStage::AwaitingSecrets));

        let answers = [
            (
                Ok(Accepted::Now { held: [7; 32] }),
                Outcome::Accepted { held: [7; 32] },
            ),
            (
                Ok(Accepted::AlreadyHeld { held: [8; 32] }),
                Outcome::AlreadyHeld { held: [8; 32] },
            ),
            (
                Err(DeliveryRefused::NotForThisGuard { what: "lease" }),
                Outcome::Refused {
                    code: RefusalCode::NotForThisGuard,
                    text: "the package was opened for another lease than that of this guard"
                        .to_owned(),
                },
            ),
            (
                Err(DeliveryRefused::IssuedLater {
                    issued_at: 300,
                    now: 100,
                }),
                Outcome::Refused {
                    code: RefusalCode::IssuedLater,
                    text: DeliveryRefused::IssuedLater {
                        issued_at: 300,
                        now: 100,
                    }
                    .to_string(),
                },
            ),
            (
                Err(DeliveryRefused::KeyHeld {
                    stage: "starting".to_owned(),
                }),
                Outcome::Refused {
                    code: RefusalCode::KeyHeld,
                    text: "the guard already holds a state key and does not serve: starting"
                        .to_owned(),
                },
            ),
        ];
        for (id, (answer, outcome)) in (1..).zip(answers) {
            rustix::net::send(&serve_end, &deliver(id), SendFlags::empty()).unwrap();
            let delivery = tokio::time::timeout(Duration::from_secs(1), taken.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(**delivery.key.key, [0x5e; 32]);
            assert_eq!(
                delivery.key.terms,
                Terms {
                    epoch: 3,
                    issued_at: 1_766_300_000,
                    min_height: 42,
                    config: [4; 32],
                }
            );
            assert_eq!(
                delivery.key.opened_for,
                OpenedFor {
                    lease: Lease::parse(LEASE).unwrap(),
                    service: echo(),
                    sender: sender(),
                }
            );
            assert_eq!(delivery.hpke, [0x4b; 32]);
            delivery.answer.send(answer).unwrap();
            assert_eq!(
                tokio::task::spawn_blocking({
                    let serve_end = serve_end.try_clone().unwrap();
                    move || next(&serve_end)
                })
                .await
                .unwrap(),
                ToServe::Answer(Answer {
                    id: FrameId([id; 16]),
                    outcome,
                })
            );
        }
    }

    /// Adresat z nazwą, która nie jest nazwą usługi, nie daje łącza.
    #[test]
    fn an_addressee_needs_the_name_of_a_service() {
        let (_stage, stages) = watch::channel(Stage::AwaitingSecrets);
        let (deliveries, _taken) = mpsc::channel(1);
        let addressee = Addressee {
            service: "Mania/echo".to_owned(),
            ..addressee()
        };
        assert!(ServeLink::new(addressee, stages, deliveries).is_err());
    }
}
