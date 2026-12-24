//! Zamknięta sieć poda (K17 S0.6): komórka mówi kubeletowi, że wystartowała, dopiero gdy polityka
//! sieci poda działa, a kubelet nie startuje przed tym ani strażnika, ani łącznika, ani programu.
//!
//! Klaster wpuszcza reguły polityki do sieci poda dopiero, gdy pozna jego adres, czyli chwilę po
//! starcie. Do tego czasu pod łączy się z dowolnym adresem. Komórka próbuje więc trzech adresów,
//! do których pod bez polityki dochodzi, a pod komórki z polityką nie ([`Place`]). Sieć jest zamknięta,
//! gdy w [`REFUSALS`] rundach z rzędu nie odpowie żaden z trzech: jeden, który akurat nie działa, nie
//! wygląda jak polityka.
//!
//! To chroni przed kolejnością startu, a nie przed providerem: sieć poda należy do niego.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

/// Port serwera nazw.
pub const DNS: u16 = 53;

/// Port kubeleta.
pub const KUBELET: u16 = 10250;

/// Najdłuższa jedna próba połączenia. Polityka zwykle porzuca pakiety, więc próba kończy się czasem.
pub const ATTEMPT: Duration = Duration::from_secs(1);

/// Odstęp między rundami prób.
pub const PAUSE: Duration = Duration::from_millis(250);

/// Tyle rund bez żadnej odpowiedzi z rzędu to zamknięta sieć: jeden zgubiony pakiet nią nie jest.
pub const REFUSALS: u32 = 2;

/// Do czego pod dochodzi tylko w otwartej sieci.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Serwer nazw klastra.
    NameServer,
    /// API klastra.
    ClusterApi,
    /// Kubelet węzła, na którym stoi pod.
    Kubelet,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Place::NameServer => "the name server of the cluster",
            Place::ClusterApi => "the API of the cluster",
            Place::Kubelet => "the kubelet of its node",
        })
    }
}

/// Trzy niezależne adresy, których próbuje komórka.
pub type Targets = [(Place, SocketAddr); 3];

/// Dlaczego sieć poda nie jest jeszcze uznana za zamkniętą.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotClosed {
    /// Nie ma jeszcze [`REFUSALS`] rund.
    #[error("the cell still checks whether the network of the pod is closed")]
    Unknown,
    /// Pod dochodzi do tego adresu.
    #[error("the network of the pod is still open: the cell reaches {0}")]
    Reaches(Place),
}

/// Czy sieć poda jest już zamknięta. Raz zamknięta, zostaje zamknięta: polityka stoi, dopóki stoi pod.
#[derive(Debug, Clone)]
pub struct Network(Arc<Mutex<Result<(), NotClosed>>>);

impl Default for Network {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Err(NotClosed::Unknown))))
    }
}

impl Network {
    /// Czy [`Network::follow`] zobaczyło zamkniętą sieć, a jeśli nie, to dlaczego.
    ///
    /// # Errors
    ///
    /// [`NotClosed`], dopóki sieć nie jest zamknięta.
    pub fn closed(&self) -> Result<(), NotClosed> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, state: Result<(), NotClosed>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// Próbuje `targets` rundami, aż w [`REFUSALS`] rundach z rzędu nie odpowie żaden.
    pub async fn follow(&self, targets: Targets) {
        let since = Instant::now();
        let mut quiet = 0;
        loop {
            match reached(targets).await {
                Some(place) => {
                    quiet = 0;
                    let open = Err(NotClosed::Reaches(place));
                    if self.closed() != open {
                        tracing::warn!(%place, "the network of the pod is open: no container after this one starts");
                    }
                    self.set(open);
                }
                None => quiet += 1,
            }
            if quiet == REFUSALS {
                break;
            }
            tokio::time::sleep(PAUSE).await;
        }
        self.set(Ok(()));
        tracing::info!(after = ?since.elapsed(), "the network of the pod is closed");
    }
}

/// Pierwszy adres z `targets`, do którego pod się łączy; próby biegną naraz.
async fn reached(targets: Targets) -> Option<Place> {
    let [a, b, c] = targets.map(|(place, address)| async move {
        let attempt = tokio::time::timeout(ATTEMPT, TcpStream::connect(address)).await;
        matches!(attempt, Ok(Ok(_))).then_some(place)
    });
    let (a, b, c) = tokio::join!(a, b, c);
    a.or(b).or(c)
}

/// Pierwszy serwer nazw z tekstu pliku resolvera, jak bierze go system.
pub fn name_server(text: &str) -> Option<IpAddr> {
    text.lines().find_map(|line| {
        let mut words = line.split_ascii_whitespace();
        (words.next() == Some("nameserver")).then(|| words.next()?.parse().ok())?
    })
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;

    const PLACES: [Place; 3] = [Place::NameServer, Place::ClusterApi, Place::Kubelet];

    /// Trzy adresy; słucha tylko pod tymi z `up`.
    async fn cluster(up: &[Place]) -> (Targets, Vec<TcpListener>) {
        let mut listening = Vec::new();
        let mut targets = Vec::new();
        for place in PLACES {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            targets.push((place, listener.local_addr().unwrap()));
            if up.contains(&place) {
                listening.push(listener);
            }
        }
        (targets.try_into().unwrap(), listening)
    }

    /// Następna próba połączenia z `listener`; bez niej test kończy się błędem, a nie czeka.
    async fn asked(listener: &TcpListener) {
        tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("another round")
            .unwrap();
    }

    fn follow(network: &Network, targets: Targets) -> JoinHandle<()> {
        let network = network.clone();
        tokio::spawn(async move { network.follow(targets).await })
    }

    #[test]
    fn the_first_name_server_of_the_file_is_taken() {
        let pod = "search a.svc.cluster.local svc.cluster.local\nnameserver 10.96.0.10\nnameserver 10.96.0.11\noptions ndots:5\n";
        assert_eq!(name_server(pod), Some("10.96.0.10".parse().unwrap()));
        assert_eq!(
            name_server("# nameserver 1.1.1.1\nnameserver fd00::a\n"),
            Some("fd00::a".parse().unwrap())
        );
        for none in [
            "",
            "nameserver\n",
            "nameserver x\n",
            "nameservers 1.1.1.1\n",
        ] {
            assert_eq!(name_server(none), None, "{none:?}");
        }
    }

    /// Każdy z trzech adresów sam wystarcza, żeby sieć była otwarta, a stan mówi, który to.
    #[tokio::test]
    async fn one_place_that_answers_keeps_the_network_open() {
        for place in PLACES {
            let (targets, listening) = cluster(&[place]).await;
            let [listener] = <[TcpListener; 1]>::try_from(listening).unwrap();
            let network = Network::default();
            assert_eq!(network.closed(), Err(NotClosed::Unknown));
            let following = follow(&network, targets);
            // Więcej rund, niż trzeba cichych; stan jest pewny od drugiej.
            for round in 0..=REFUSALS + 1 {
                asked(&listener).await;
                if round > 0 {
                    assert_eq!(network.closed(), Err(NotClosed::Reaches(place)));
                }
            }
            assert!(!following.is_finished(), "{place}");
            drop(listener);
            following.await.unwrap();
            assert_eq!(network.closed(), Ok(()), "{place}");
        }
    }

    /// Jedna cicha runda między odpowiedziami nie zamyka sieci i nie liczy się do następnych.
    #[tokio::test]
    async fn one_quiet_round_between_two_answers_does_not_close_the_network() {
        let (targets, listening) = cluster(&[Place::ClusterApi]).await;
        let network = Network::default();
        let following = follow(&network, targets);
        asked(&listening[0]).await;
        let address = listening[0].local_addr().unwrap();
        drop(listening);
        // Następna runda jest cicha; port wraca przed kolejną.
        tokio::time::sleep(PAUSE + PAUSE / 2).await;
        let listener = TcpListener::bind(address).await.unwrap();
        asked(&listener).await;
        let since = Instant::now();
        assert!(network.closed().is_err());
        // Rundy liczą się od nowa: jeszcze dwie ciche, a nie jedna.
        drop(listener);
        following.await.unwrap();
        assert!(since.elapsed() > PAUSE * 3 / 2, "{:?}", since.elapsed());
        assert_eq!(network.closed(), Ok(()));
    }
}
