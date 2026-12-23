//! Łącze z `serve` po stronie strażnika (tylko Linux): lustro [`crate::guard_link`].
//!
//! Strażnik dostaje od nadzorcy koniec łącza każdej generacji ([`crate::control`]) i podaje go
//! [`ServeLink::relink`]. Na każde łącze od razu idzie jego stan ([`Ready`]: stan strażnika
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
use rustix::net::{RecvFlags, SendFlags, Shutdown};
use tokio::sync::{mpsc, oneshot, watch};

use crate::link::{
    self, Answer, Deliver, GuardStage, MAX_FRAME, Outcome, Ready, RefusalCode, ToGuard, ToServe,
};

#[derive(Debug)]
struct Current {
    generation: u64,
    link: Arc<OwnedFd>,
}

/// Łącze strażnika z `serve` przez kolejne generacje.
#[derive(Debug)]
pub struct ServeLink {
    current: Mutex<Option<Current>>,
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

    /// Łącze generacji `generation`: zastępuje poprzednie (budzi i kończy jego wątek) i od razu
    /// dostaje bieżący stan.
    pub fn relink(self: &Arc<Self>, generation: u64, link: OwnedFd) -> io::Result<()> {
        let link = Arc::new(link);
        {
            let mut current = self.current.lock().expect("the link lock is not poisoned");
            if let Some(previous) = current.replace(Current {
                generation,
                link: Arc::clone(&link),
            }) {
                let _ = rustix::net::shutdown(&*previous.link, Shutdown::Both);
            }
            self.send_ready(current.as_ref());
        }

        let this = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("serve-link-{generation}"))
            .spawn(move || this.read(generation, &link))?;
        Ok(())
    }

    /// Wypycha każdą zmianę stanu strażnika na bieżące łącze, aż stan zniknie (koniec życia
    /// strażnika).
    pub async fn push(self: Arc<Self>) {
        let mut stage = self.stage.clone();
        while stage.changed().await.is_ok() {
            let current = self.current.lock().expect("the link lock is not poisoned");
            self.send_ready(current.as_ref());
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
    fn send_ready(&self, current: Option<&Current>) {
        let Some(current) = current else {
            return;
        };
        let frame = link::encode_to_serve(&ToServe::Ready(Box::new(self.ready())));
        if let Err(error) = send(&current.link, &frame) {
            tracing::warn!(generation = current.generation, %error, "the state to serve");
        }
    }

    /// Czyta dostawy łącza `generation` do jego końca.
    fn read(&self, generation: u64, link: &OwnedFd) {
        let mut buffer = zeroize::Zeroizing::new([0; MAX_FRAME]);
        loop {
            let length = match rustix::net::recv(link, &mut *buffer, RecvFlags::TRUNC) {
                Ok((_, 0)) => break,
                Ok((_, length)) => length,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    tracing::error!(generation, %error, "the link to serve");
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
                        tracing::warn!(generation, %error, "the answer to serve");
                    }
                }
                Err(error) => tracing::error!(generation, %error, "a frame from serve"),
            }
        }
        tracing::info!(generation, "the link to serve ended");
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

    /// Nowe łącze dostaje od razu bieżący stan z adresatem, a każda zmiana stanu idzie na
    /// bieżące łącze; łącze poprzedniej generacji się kończy.
    #[tokio::test(flavor = "multi_thread")]
    async fn each_link_gets_the_state_and_each_change_of_it() {
        let (stage, stages) = watch::channel(Stage::AwaitingSecrets);
        let (deliveries, _taken) = mpsc::channel(1);
        let link = ServeLink::new(addressee(), stages, deliveries).unwrap();
        tokio::spawn(Arc::clone(&link).push());

        let (first, guard_end) = pair();
        link.relink(1, guard_end).unwrap();
        assert_eq!(next(&first), ready(GuardStage::AwaitingSecrets));
        stage.send_replace(Stage::Starting {
            reason: "no header".to_owned(),
        });
        tokio::task::yield_now().await;
        assert_eq!(next(&first), ready(GuardStage::Starting));

        let (second, guard_end) = pair();
        link.relink(2, guard_end).unwrap();
        assert_eq!(next(&second), ready(GuardStage::Starting));
        let mut buffer = [0; MAX_FRAME];
        assert_eq!(
            rustix::net::recv(&first, &mut buffer, RecvFlags::empty())
                .unwrap()
                .1,
            0,
            "the link of the first generation ends"
        );
        stage.send_replace(Stage::Refusing {
            reason: "broken".to_owned(),
        });
        tokio::task::yield_now().await;
        assert_eq!(next(&second), ready(GuardStage::Refusing));
    }

    /// Dostawa z łącza trafia do życia strażnika z kluczem, warunkami i odbiorcą, a wynik wraca
    /// z id dostawy; każda odmowa ma swój kod i tekst.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_delivery_reaches_the_guard_and_its_outcome_comes_back() {
        let (_stage, stages) = watch::channel(Stage::AwaitingSecrets);
        let (deliveries, mut taken) = mpsc::channel(1);
        let link = ServeLink::new(addressee(), stages, deliveries).unwrap();
        let (serve_end, guard_end) = pair();
        link.relink(1, guard_end).unwrap();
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
