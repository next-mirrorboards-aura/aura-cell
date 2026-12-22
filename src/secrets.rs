//! Sekrety po stronie `serve`: klucz HPKE oferty i otwarcie pakietu (FW-183: klucz i pakiet są
//! poza strażnikiem, strażnik dostaje tylko klucz stanu).
//!
//! Klucz oferty należy do jednej generacji łącza ze strażnikiem: powstaje dopiero przy łączu tej
//! generacji, a ginie, gdy łącze się kończy albo przychodzi nowe ([`Offers::forget`]). Pakiet
//! zapieczętowany dla klucza z czasu poprzedniego procesu strażnika nie otworzy się więc u nowego
//! (FW-309, AF-Q282: klucz odbioru sekretów żyje tyle co jeden proces strażnika). Klucz żyje też
//! najwyżej [`OFFER_LIFETIME`] i otwiera najwyżej jeden pakiet: po każdym udanym otwarciu, także
//! gdy strażnik potem odmówi, `serve` go zapomina (M9 przeglądu planu S4). Raport dostaje nowy
//! klucz, gdy bieżącemu zostało mniej niż [`OFFER_MARGIN`]; poprzedni otwiera jeszcze do swojego
//! końca, więc nadawca, który go właśnie dostał, zdąży.
//!
//! Samo otwarcie robi [`Opener`]: w komórce `aura_chain_sdk::secrets::open_in_cell`, w testach
//! atrapa.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use zeroize::Zeroizing;

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::Service;
use aura_chain_sdk::secrets::SenderKey;

use crate::link::Ready;

/// Najdłuższe życie klucza oferty.
pub const OFFER_LIFETIME: Duration = Duration::from_secs(300);

/// Najmniej czasu, które raport daje nadawcy na pieczętowanie i dostawę.
pub const OFFER_MARGIN: Duration = Duration::from_secs(60);

/// Największy pakiet w `POST /secrets`: pakiet klucza stanu (jeden sekret 32 B) z nagłówkiem
/// i podpisem ma kilkaset bajtów.
pub const MAX_PACKAGE: usize = 4096;

/// Odbiorca pakietu, którym jest ta komórka i jej strażnik: z [`Ready`] strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub lease: Lease,
    pub service: Service,
    pub epoch: u64,
    pub config_hash: [u8; 32],
    pub sender: SenderKey,
}

impl Recipient {
    /// Odbiorca ze stanu strażnika.
    pub fn of(ready: &Ready) -> Recipient {
        Recipient {
            lease: ready.lease.clone(),
            service: ready.service.clone(),
            epoch: ready.epoch,
            config_hash: ready.config_hash,
            sender: ready.sender,
        }
    }
}

/// Klucz stanu z otwartego pakietu i warunki pakietu. `Debug` nie pokazuje klucza.
pub struct Opened {
    /// Klucz stanu, na stercie.
    pub key: Box<Zeroizing<[u8; 32]>>,
    /// Czas podpisu pakietu, sekundy Unix.
    pub issued_at: u64,
    /// Najmniejsza wysokość aury z pakietu.
    pub min_height: u64,
}

impl fmt::Debug for Opened {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Opened")
            .field("issued_at", &self.issued_at)
            .field("min_height", &self.min_height)
            .finish_non_exhaustive()
    }
}

/// Pakiet, który się nie otwiera; nazwa idzie w odpowiedzi `/secrets`, bez treści.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the package does not open: {0}")]
pub struct OpenRefusal(pub &'static str);

/// Klucz HPKE oferty. Jego `Debug` nie pokazuje klucza prywatnego (`Offers` i tak go nie woła).
pub trait OfferKey: Send + Sync + fmt::Debug {
    /// Klucz publiczny, który raport wiąże.
    fn public(&self) -> [u8; 32];
    /// Otwiera `package` dla odbiorcy `recipient` i bierze z niego klucz stanu.
    fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal>;
}

/// Brak klucza oferty: losowość zawiodła.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("no offer key: {0}")]
pub struct NoKey(pub &'static str);

/// Źródło kluczy ofert.
pub trait Opener: Send + Sync + fmt::Debug {
    /// Nowy klucz z bezpiecznej losowości.
    fn generate(&self) -> Result<Box<dyn OfferKey>, NoKey>;
}

struct Offer {
    generation: u64,
    made: Instant,
    key: Arc<dyn OfferKey>,
}

/// Bez klucza: tylko generacja, wiek i klucz publiczny (L-4 przeglądu kodu S4).
impl fmt::Debug for Offer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Offer")
            .field("generation", &self.generation)
            .field("made", &self.made)
            .field("public", &self.key.public())
            .finish_non_exhaustive()
    }
}

impl Offer {
    fn left(&self, now: Instant) -> Duration {
        OFFER_LIFETIME.saturating_sub(now.saturating_duration_since(self.made))
    }
}

/// Klucze ofert bieżącej generacji: najwyżej bieżący i poprzedni. Klucze starszych generacji
/// znikają przy każdym użyciu; pytanie z generacją starszą niż klucze nie rusza kluczy (L-5
/// przeglądu kodu S4: spóźnione żądanie nie kasuje klucza nowej generacji).
#[derive(Debug)]
pub struct Offers {
    opener: Arc<dyn Opener>,
    keys: Mutex<Vec<Offer>>,
}

/// Zostawia klucze generacji `generation` i nowszych, żywe w `now`.
fn prune(keys: &mut Vec<Offer>, generation: u64, now: Instant) {
    keys.retain(|offer| offer.generation >= generation && offer.left(now) > Duration::ZERO);
}

impl Offers {
    pub fn new(opener: Arc<dyn Opener>) -> Offers {
        Offers {
            opener,
            keys: Mutex::new(Vec::new()),
        }
    }

    /// Klucz publiczny do raportu generacji `generation` i czas, który mu zostaje.
    pub fn for_quote(&self, generation: u64, now: Instant) -> Result<([u8; 32], Duration), NoKey> {
        let mut keys = self.keys.lock().expect("the offers lock is not poisoned");
        prune(&mut keys, generation, now);
        if keys.iter().any(|offer| offer.generation > generation) {
            return Err(NoKey("the link has a newer generation"));
        }
        if let Some(offer) = keys.last()
            && offer.left(now) >= OFFER_MARGIN
        {
            return Ok((offer.key.public(), offer.left(now)));
        }
        let offer = Offer {
            generation,
            made: now,
            key: Arc::from(self.opener.generate()?),
        };
        let answer = (offer.key.public(), offer.left(now));
        keys.push(offer);
        if keys.len() > 2 {
            keys.remove(0);
        }
        Ok(answer)
    }

    /// Otwiera `package` dla `recipient` żywym kluczem generacji `generation`; klucz, który
    /// otworzył, ginie. Daje klucz stanu i klucz publiczny oferty.
    pub fn open(
        &self,
        generation: u64,
        package: &[u8],
        recipient: &Recipient,
        now: Instant,
    ) -> Result<(Opened, [u8; 32]), OpenRefusal> {
        let mut keys = self.keys.lock().expect("the offers lock is not poisoned");
        prune(&mut keys, generation, now);
        let mut refusal = OpenRefusal("no_offer");
        for index in (0..keys.len()).rev() {
            if keys[index].generation != generation {
                continue;
            }
            match keys[index].key.open(package, recipient) {
                Ok(opened) => {
                    let public = keys[index].key.public();
                    keys.remove(index);
                    return Ok((opened, public));
                }
                Err(error) => refusal = error,
            }
        }
        Err(refusal)
    }

    /// Zapomina klucze każdej generacji poza `current`; bez łącza (`None`) wszystkie.
    pub fn forget_except(&self, current: Option<u64>) {
        self.keys
            .lock()
            .expect("the offers lock is not poisoned")
            .retain(|offer| Some(offer.generation) == current);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use super::*;

    /// Atrapa klucza: pakiet to `klucz publiczny ‖ klucz stanu ‖ u64 czas ‖ u64 wysokość`,
    /// otwiera się tylko dla swojego klucza i odbiorcy z usługą `mania/echo`.
    #[derive(Debug)]
    pub(crate) struct FakeKey(pub [u8; 32]);

    impl OfferKey for FakeKey {
        fn public(&self) -> [u8; 32] {
            self.0
        }

        fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal> {
            let package: &[u8; 80] = package.try_into().map_err(|_| OpenRefusal("format"))?;
            if package[..32] != self.0 {
                return Err(OpenRefusal("decrypt"));
            }
            if recipient.service.as_str() != "mania/echo" {
                return Err(OpenRefusal("recipient"));
            }
            let mut key = Box::new(Zeroizing::new([0; 32]));
            key.copy_from_slice(&package[32..64]);
            Ok(Opened {
                key,
                issued_at: u64::from_be_bytes(package[64..72].try_into().unwrap()),
                min_height: u64::from_be_bytes(package[72..80].try_into().unwrap()),
            })
        }
    }

    /// Atrapa źródła: kolejne klucze to bajty 1, 2, 3…
    #[derive(Debug, Default)]
    pub(crate) struct FakeOpener(AtomicU8);

    impl Opener for FakeOpener {
        fn generate(&self) -> Result<Box<dyn OfferKey>, NoKey> {
            Ok(Box::new(FakeKey(
                [self.0.fetch_add(1, Ordering::SeqCst) + 1; 32],
            )))
        }
    }

    /// Pakiet atrapy dla klucza `public`.
    pub(crate) fn package(
        public: [u8; 32],
        key: [u8; 32],
        issued_at: u64,
        min_height: u64,
    ) -> Vec<u8> {
        [
            &public[..],
            &key[..],
            &issued_at.to_be_bytes()[..],
            &min_height.to_be_bytes()[..],
        ]
        .concat()
    }

    /// Punkt bazowy Ed25519: klucz nadawcy, który komórka przyjmuje.
    pub(crate) const SENDER: [u8; 32] = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ];

    pub(crate) fn sender() -> SenderKey {
        SenderKey::from_bytes(SENDER).unwrap()
    }

    pub(crate) fn echo() -> Service {
        Service::parse("mania/echo").unwrap()
    }

    pub(crate) fn recipient() -> Recipient {
        Recipient {
            lease: Lease::parse("akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f").unwrap(),
            service: echo(),
            epoch: 1,
            config_hash: [4; 32],
            sender: sender(),
        }
    }

    fn offers() -> Offers {
        Offers::new(Arc::new(FakeOpener::default()))
    }

    /// Raport dostaje ten sam klucz, póki zostaje mu co najmniej margines, potem nowy; poprzedni
    /// otwiera do swojego końca, a każdy klucz otwiera jeden pakiet.
    #[test]
    fn a_key_opens_one_package_until_it_ends() {
        let offers = offers();
        let start = Instant::now();
        let (first, left) = offers.for_quote(1, start).unwrap();
        assert_eq!((first, left), ([1; 32], OFFER_LIFETIME));
        let late = start + OFFER_LIFETIME - OFFER_MARGIN;
        assert_eq!(offers.for_quote(1, late), Ok((first, OFFER_MARGIN)));
        let late = late + Duration::from_secs(1);
        let (second, _) = offers.for_quote(1, late).unwrap();
        assert_eq!(second, [2; 32]);

        // Pakiet dla pierwszego otwiera się jeszcze przed jego końcem, raz.
        let sealed = package(first, [0x5e; 32], 7, 9);
        let (opened, public) = offers.open(1, &sealed, &recipient(), late).unwrap();
        assert_eq!(
            (**opened.key, opened.issued_at, opened.min_height, public),
            ([0x5e; 32], 7, 9, first)
        );
        assert!(matches!(
            offers.open(1, &sealed, &recipient(), late),
            Err(OpenRefusal("decrypt"))
        ));

        // Drugi kończy się po swoim czasie.
        let sealed = package(second, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(1, &sealed, &recipient(), late + OFFER_LIFETIME),
            Err(OpenRefusal("no_offer"))
        ));
    }

    /// Klucz należy do generacji łącza: pakiet dla klucza poprzedniej generacji się nie otwiera,
    /// a zapomniany klucz też nie.
    #[test]
    fn a_key_belongs_to_one_generation_of_the_link() {
        let offers = offers();
        let now = Instant::now();
        let (first, _) = offers.for_quote(1, now).unwrap();
        let sealed = package(first, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(2, &sealed, &recipient(), now),
            Err(OpenRefusal("no_offer"))
        ));
        let (second, _) = offers.for_quote(2, now).unwrap();
        assert_ne!(second, first);
        assert!(matches!(
            offers.open(2, &sealed, &recipient(), now),
            Err(OpenRefusal("decrypt"))
        ));

        offers.forget_except(None);
        let sealed = package(second, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(2, &sealed, &recipient(), now),
            Err(OpenRefusal("no_offer"))
        ));
    }

    /// L-5 przeglądu kodu S4: spóźnione żądanie starszej generacji nie kasuje klucza nowej ani nie
    /// dostaje klucza dla starej, a `follow` zapomina tylko inne generacje.
    #[test]
    fn a_late_request_of_an_older_generation_leaves_the_newer_key() {
        let offers = offers();
        let now = Instant::now();
        let (newer, _) = offers.for_quote(2, now).unwrap();
        assert_eq!(
            offers.for_quote(1, now),
            Err(NoKey("the link has a newer generation"))
        );
        let sealed = package(newer, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(1, &sealed, &recipient(), now),
            Err(OpenRefusal("no_offer"))
        ));
        offers.forget_except(Some(2));
        assert!(offers.open(2, &sealed, &recipient(), now).is_ok());
    }

    /// L-4 przeglądu kodu S4: `Debug` ofert nie woła `Debug` klucza.
    #[test]
    fn the_offers_do_not_show_their_keys() {
        #[derive(Debug)]
        struct Leaky {
            #[allow(dead_code)]
            private: [u8; 4],
        }
        impl OfferKey for Leaky {
            fn public(&self) -> [u8; 32] {
                [1; 32]
            }
            fn open(&self, _: &[u8], _: &Recipient) -> Result<Opened, OpenRefusal> {
                Err(OpenRefusal("decrypt"))
            }
        }
        #[derive(Debug)]
        struct LeakyOpener;
        impl Opener for LeakyOpener {
            fn generate(&self) -> Result<Box<dyn OfferKey>, NoKey> {
                Ok(Box::new(Leaky { private: [0xab; 4] }))
            }
        }
        let offers = Offers::new(Arc::new(LeakyOpener));
        offers.for_quote(1, Instant::now()).unwrap();
        let shown = format!("{offers:?}");
        assert!(shown.contains("generation: 1"), "{shown}");
        assert!(
            !shown.contains("private") && !shown.contains("171"),
            "{shown}"
        );
    }

    /// Odmowa klucza przechodzi z nazwą, a klucz zostaje: pakiet nie do tego odbiorcy go nie zużywa.
    #[test]
    fn a_refusal_keeps_the_key() {
        let offers = offers();
        let now = Instant::now();
        let (first, _) = offers.for_quote(1, now).unwrap();
        let sealed = package(first, [0x5e; 32], 7, 9);
        let other = Recipient {
            service: Service::parse("mania/other").unwrap(),
            ..recipient()
        };
        assert!(matches!(
            offers.open(1, &sealed, &other, now),
            Err(OpenRefusal("recipient"))
        ));
        assert!(offers.open(1, &sealed, &recipient(), now).is_ok());
        let shown = format!(
            "{:?}",
            Opened {
                key: Box::new(Zeroizing::new([0x5e; 32])),
                issued_at: 1,
                min_height: 2
            }
        );
        assert!(!shown.contains("94"), "{shown}");
    }
}
