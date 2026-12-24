//! Sekrety po stronie `serve`: klucz HPKE oferty i otwarcie pakietu (FW-183: klucz i pakiet są
//! poza strażnikiem, strażnik dostaje tylko klucz stanu, a łącznik tylko swoją część).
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
//! Samo otwarcie robi klucz z [`Opener`]: w komórce [`CellOpener`], czyli para HPKE i
//! `aura_chain_sdk::secrets::open_in_cell` z SDK aury, w testach atrapa.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;
use zeroize::Zeroizing;

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::{Service, ServiceError};
use aura_chain_sdk::checkpoint;
use aura_chain_sdk::secrets::{
    self, CellSecrets, HpkeSecret, OpenError, Refused, SenderKey, SystemRandom, open_in_cell,
};
use aura_guard::config::Config;
use aura_guard::life::Addressee;

use crate::link::Ready;

/// Najdłuższe życie klucza oferty.
pub const OFFER_LIFETIME: Duration = Duration::from_secs(300);

/// Najmniej czasu, które raport daje nadawcy na pieczętowanie i dostawę.
pub const OFFER_MARGIN: Duration = Duration::from_secs(60);

/// Odbiorca pakietu, którym jest ta komórka i jej strażnik.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub lease: Lease,
    pub service: Service,
    pub epoch: u64,
    pub config_hash: [u8; 32],
    pub sender: SenderKey,
}

impl Recipient {
    /// Odbiorca z konfiguracji strażnika `config`: tej samej, z której strażnik składa swojego
    /// ([`Addressee`]). Nazwa usługi musi być nazwą usługi (FW-101).
    pub fn of(config: &Config) -> Result<Recipient, ServiceError> {
        let Addressee {
            lease,
            service,
            epoch,
            config,
            sender,
        } = Addressee::of(config);
        Ok(Recipient {
            lease,
            service: Service::parse(&service)?,
            epoch,
            config_hash: config,
            sender,
        })
    }

    /// Odbiorca, za którego strażnik się podaje w swoim stanie.
    pub fn told(ready: &Ready) -> Recipient {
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
    /// Świeży punkt kontrolny aury (FW-332).
    pub checkpoint: checkpoint::Delivered,
    /// Czas podpisu pakietu, sekundy Unix.
    pub issued_at: u64,
    /// Najmniejsza wysokość aury z pakietu.
    pub min_height: u64,
    /// Sekret łącznika, gdy komórka go ma (FW-338).
    pub connector: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Opened {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Opened")
            .field("issued_at", &self.issued_at)
            .field("min_height", &self.min_height)
            .field("checkpoint", &self.checkpoint)
            .field("connector", &self.connector.is_some())
            .finish_non_exhaustive()
    }
}

/// Powód, dla którego pakiet się nie otwiera: zamknięty zbiór nazw odpowiedzi `/secrets`
/// (kontrakt dostawy w SDK, testdata/cell/delivery.json, razem z kodami strażnika).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Package {
    /// Brak klucza oferty tej generacji: nowy raport.
    NoOffer,
    /// Pakiet nie ma kształtu pakietu.
    Format,
    /// Inna epoka klucza.
    Epoch,
    /// Pakiet nie od nadawcy, którego komórka bierze.
    Sender,
    /// Podpis się nie zgadza.
    Signature,
    /// Pakiet do innego klucza oferty: inny przebieg albo stara oferta (przejściowe).
    RecipientKey,
    /// Pakiet dla innego najmu, usługi albo konfiguracji strażnika (trwałe).
    RecipientGuard,
    /// Pakiet nie otwiera się kluczem oferty.
    Decrypt,
    /// Treść to nie sekrety.
    Content,
    /// Sekrety to nie te, które bierze ta komórka: klucz stanu, punkt kontrolny i, gdy ma łącznik, jego część.
    WrongSecrets,
}

impl Package {
    /// Wszystkie powody.
    pub const ALL: [Self; 10] = [
        Self::NoOffer,
        Self::Format,
        Self::Epoch,
        Self::Sender,
        Self::Signature,
        Self::RecipientKey,
        Self::RecipientGuard,
        Self::Decrypt,
        Self::Content,
        Self::WrongSecrets,
    ];

    /// Nazwa w odpowiedzi `/secrets`.
    pub fn name(self) -> &'static str {
        match self {
            Self::NoOffer => "no_offer",
            Self::Format => "format",
            Self::Epoch => "epoch",
            Self::Sender => "sender",
            Self::Signature => "signature",
            Self::RecipientKey => "recipient_key",
            Self::RecipientGuard => "recipient_guard",
            Self::Decrypt => "decrypt",
            Self::Content => "content",
            Self::WrongSecrets => "wrong_secrets",
        }
    }
}

impl fmt::Display for Package {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Pakiet, który się nie otwiera; nazwa idzie w odpowiedzi `/secrets`, bez treści.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OpenRefusal {
    /// Klucz oferty zostaje: pakiet go nie zużył (inny klucz, odbiorca, podpis…).
    #[error("the package does not open: {0}")]
    Kept(Package),
    /// Klucz oferty otworzył pakiet i przepadł, ale treść nie jest kluczem stanu: [`Offers`]
    /// zapomina klucz, którego nie ma już czym otworzyć.
    #[error("the package opens, but it is not a state key: {0}")]
    Spent(Package),
}

impl OpenRefusal {
    /// Nazwa odmowy w odpowiedzi `/secrets`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Kept(why) | Self::Spent(why) => why.name(),
        }
    }
}

/// Klucz HPKE oferty. Jego `Debug` nie pokazuje klucza prywatnego (`Offers` i tak go nie woła).
pub trait OfferKey: Send + Sync + fmt::Debug {
    /// Klucz publiczny, który raport wiąże.
    fn public(&self) -> [u8; 32];
    /// Otwiera `package` dla odbiorcy `recipient` i bierze z niego klucz stanu.
    fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal>;
}

/// Brak klucza oferty dla generacji łącza, o którą pyta raport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("no offer key: {0}")]
pub struct NoKey(pub &'static str);

/// Źródło kluczy ofert.
pub trait Opener: Send + Sync + fmt::Debug {
    /// Nowy klucz z bezpiecznej losowości.
    fn generate(&self) -> Box<dyn OfferKey>;
}

/// Klucze ofert komórki: pary HPKE z losowości systemu, które otwierają pakiet funkcją
/// [`open_in_cell`] SDK aury.
#[derive(Debug, Clone, Copy)]
pub struct CellOpener {
    /// Czy komórka ma łącznik: pakiet niesie wtedy także jego sekret, a inaczej go nie niesie.
    pub connector: bool,
}

impl Opener for CellOpener {
    fn generate(&self) -> Box<dyn OfferKey> {
        let secret = HpkeSecret::generate(&mut SystemRandom);
        Box::new(CellKey {
            public: *secret.public(),
            secret: Mutex::new(Some(secret)),
            connector: self.connector,
        })
    }
}

/// Para HPKE jednej oferty. [`open_in_cell`] zabiera klucz prywatny i oddaje go tylko z odmową,
/// więc po otwarciu klucza już nie ma. `Debug` pokazuje sam klucz publiczny.
pub struct CellKey {
    public: [u8; 32],
    secret: Mutex<Option<HpkeSecret>>,
    connector: bool,
}

impl fmt::Debug for CellKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CellKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl OfferKey for CellKey {
    fn public(&self) -> [u8; 32] {
        self.public
    }

    fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal> {
        let mut slot = self
            .secret
            .lock()
            .expect("the offer key lock is not poisoned");
        let secret = slot.take().ok_or(OpenRefusal::Kept(Package::NoOffer))?;
        let for_cell = secrets::Recipient {
            lease: &recipient.lease,
            service: &recipient.service,
            epoch: recipient.epoch,
            config: recipient.config_hash,
            sender: recipient.sender,
        };
        match open_in_cell(package, &for_cell, secret) {
            Ok(delivered) => {
                let CellSecrets { guard, connector } = delivered
                    .for_cell(self.connector)
                    .map_err(|_| OpenRefusal::Spent(Package::WrongSecrets))?;
                Ok(Opened {
                    key: guard.key,
                    checkpoint: guard.checkpoint,
                    issued_at: guard.terms.issued_at,
                    min_height: guard.terms.min_height,
                    connector,
                })
            }
            Err(Refused { error, hpke }) => {
                *slot = Some(hpke);
                Err(OpenRefusal::Kept(match error {
                    OpenError::Envelope(_) => Package::Format,
                    OpenError::Epoch { .. } => Package::Epoch,
                    OpenError::Sender => Package::Sender,
                    OpenError::Signature => Package::Signature,
                    OpenError::Recipient("key") => Package::RecipientKey,
                    OpenError::Recipient(_) => Package::RecipientGuard,
                    OpenError::Decrypt => Package::Decrypt,
                    OpenError::Content => Package::Content,
                }))
            }
        }
    }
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
            key: Arc::from(self.opener.generate()),
        };
        let answer = (offer.key.public(), offer.left(now));
        keys.push(offer);
        if keys.len() > 2 {
            keys.remove(0);
        }
        Ok(answer)
    }

    /// Otwiera `package` dla `recipient` żywym kluczem generacji `generation`; klucz, który
    /// otworzył, ginie. Daje klucz stanu i klucz publiczny oferty. Gdy żaden nie otworzy, odmowa to
    /// ta klucza, dla którego jest pakiet: `RecipientKey` mówi tylko, że pakiet nie jest dla danego
    /// klucza, więc nie zakrywa odmowy innego klucza (M2 przeglądu kodu S7.3: trwałe
    /// `recipient_guard` nie staje się przejściowym `recipient_key` przy dwóch żywych ofertach).
    pub fn open(
        &self,
        generation: u64,
        package: &[u8],
        recipient: &Recipient,
        now: Instant,
    ) -> Result<(Opened, [u8; 32]), OpenRefusal> {
        let mut keys = self.keys.lock().expect("the offers lock is not poisoned");
        prune(&mut keys, generation, now);
        let mut refusal = OpenRefusal::Kept(Package::NoOffer);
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
                Err(spent @ OpenRefusal::Spent(_)) => {
                    keys.remove(index);
                    return Err(spent);
                }
                Err(kept) => {
                    if kept != OpenRefusal::Kept(Package::RecipientKey)
                        || refusal == OpenRefusal::Kept(Package::NoOffer)
                    {
                        refusal = kept;
                    }
                }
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
    use aura_chain_sdk::checkpoint::CHECKPOINT_SECRET;
    use aura_chain_sdk::secrets::{MOST_PACKAGE_BYTES, STATE_KEY_SECRET};

    /// Odmowy pakietu i strażnika to zbiór z kontraktu dostawy w SDK, a największy pakiet ten sam.
    #[test]
    fn the_refusals_and_the_largest_package_are_those_of_the_contract_of_a_delivery() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aura-chain-sdk/testdata/cell/delivery.json"
        );
        let contract: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(contract["most_package_bytes"], MOST_PACKAGE_BYTES);
        let mut ours: Vec<&str> = Package::ALL.iter().map(|why| why.name()).collect();
        ours.extend(crate::link::RefusalCode::ALL.iter().map(|code| code.name()));
        ours.sort_unstable();
        let mut theirs: Vec<&str> = contract["refusals"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        theirs.sort_unstable();
        assert_eq!(ours, theirs);
    }

    /// Stany strażnika w `/info` to stany z kontraktu dostawy w SDK, które brama podaje nadawcy
    /// (`CellEvent.guard`).
    #[test]
    fn the_stages_of_the_guard_are_those_of_the_contract_of_a_delivery() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../aura-chain-sdk/testdata/cell/delivery.json"
        );
        let contract: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut ours: Vec<&str> = crate::link::GuardStage::ALL
            .iter()
            .map(|stage| stage.name())
            .collect();
        ours.sort_unstable();
        let mut theirs: Vec<&str> = contract["guard_stages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|stage| stage.as_str().unwrap())
            .collect();
        theirs.sort_unstable();
        assert_eq!(ours, theirs);
    }

    /// Atrapa klucza: pakiet to `klucz publiczny ‖ klucz stanu ‖ u64 czas ‖ u64 wysokość`,
    /// otwiera się tylko dla swojego klucza i odbiorcy z usługą `mania/echo`.
    #[derive(Debug)]
    pub(crate) struct FakeKey(pub [u8; 32]);

    impl OfferKey for FakeKey {
        fn public(&self) -> [u8; 32] {
            self.0
        }

        fn open(&self, package: &[u8], recipient: &Recipient) -> Result<Opened, OpenRefusal> {
            let package: &[u8; 80] = package
                .try_into()
                .map_err(|_| OpenRefusal::Kept(Package::Format))?;
            if package[..32] != self.0 {
                return Err(OpenRefusal::Kept(Package::Decrypt));
            }
            if recipient.service.as_str() != "mania/echo" {
                return Err(OpenRefusal::Kept(Package::RecipientGuard));
            }
            let mut key = Box::new(Zeroizing::new([0; 32]));
            key.copy_from_slice(&package[32..64]);
            Ok(Opened {
                key,
                checkpoint: fresh(),
                issued_at: u64::from_be_bytes(package[64..72].try_into().unwrap()),
                min_height: u64::from_be_bytes(package[72..80].try_into().unwrap()),
                connector: None,
            })
        }
    }

    /// Punkt kontrolny każdego pakietu testów.
    pub(crate) fn fresh() -> checkpoint::Delivered {
        checkpoint::Delivered {
            height: 70,
            hash: [7; 32],
            operator_signature: None,
        }
    }

    /// Atrapa źródła: kolejne klucze to bajty 1, 2, 3…
    #[derive(Debug, Default)]
    pub(crate) struct FakeOpener(AtomicU8);

    impl Opener for FakeOpener {
        fn generate(&self) -> Box<dyn OfferKey> {
            Box::new(FakeKey([self.0.fetch_add(1, Ordering::SeqCst) + 1; 32]))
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
            Err(OpenRefusal::Kept(Package::Decrypt))
        ));

        // Drugi kończy się po swoim czasie.
        let sealed = package(second, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(1, &sealed, &recipient(), late + OFFER_LIFETIME),
            Err(OpenRefusal::Kept(Package::NoOffer))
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
            Err(OpenRefusal::Kept(Package::NoOffer))
        ));
        let (second, _) = offers.for_quote(2, now).unwrap();
        assert_ne!(second, first);
        assert!(matches!(
            offers.open(2, &sealed, &recipient(), now),
            Err(OpenRefusal::Kept(Package::Decrypt))
        ));

        offers.forget_except(None);
        let sealed = package(second, [0x5e; 32], 7, 9);
        assert!(matches!(
            offers.open(2, &sealed, &recipient(), now),
            Err(OpenRefusal::Kept(Package::NoOffer))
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
            Err(OpenRefusal::Kept(Package::NoOffer))
        ));
        offers.forget_except(Some(2));
        assert!(offers.open(2, &sealed, &recipient(), now).is_ok());
    }

    /// L-4 przeglądu kodu S4: `Debug` ofert nie woła `Debug` klucza. Klucz prywatny atrapy ma
    /// 32 różne bajty, więc żaden jego zapis (to, co wypisałby `Debug` klucza, lista bajtów, hex,
    /// base64) nie trafi się przypadkiem w innych polach, np. w liczbach chwili `made`.
    #[test]
    fn the_offers_do_not_show_their_keys() {
        use base64::Engine as _;

        const PRIVATE: [u8; 32] = {
            let mut bytes = [0; 32];
            let mut index = 0;
            while index < 32 {
                bytes[index] = 0xa0 + index as u8;
                index += 1;
            }
            bytes
        };
        #[derive(Debug)]
        struct Leaky {
            #[allow(dead_code)]
            private: [u8; 32],
        }
        impl OfferKey for Leaky {
            fn public(&self) -> [u8; 32] {
                [1; 32]
            }
            fn open(&self, _: &[u8], _: &Recipient) -> Result<Opened, OpenRefusal> {
                Err(OpenRefusal::Kept(Package::Decrypt))
            }
        }
        #[derive(Debug)]
        struct LeakyOpener;
        impl Opener for LeakyOpener {
            fn generate(&self) -> Box<dyn OfferKey> {
                Box::new(Leaky { private: PRIVATE })
            }
        }
        let offers = Offers::new(Arc::new(LeakyOpener));
        offers.for_quote(1, Instant::now()).unwrap();
        let shown = format!("{offers:?}");
        assert!(shown.contains("generation: 1"), "{shown}");
        let hex: String = PRIVATE.iter().map(|byte| format!("{byte:02x}")).collect();
        for leaked in [
            format!("{:?}", Leaky { private: PRIVATE }),
            format!("{PRIVATE:?}"),
            hex,
            base64::engine::general_purpose::STANDARD.encode(PRIVATE),
        ] {
            assert!(!shown.contains(&leaked), "{leaked} in {shown}");
        }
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
            Err(OpenRefusal::Kept(Package::RecipientGuard))
        ));
        assert!(offers.open(1, &sealed, &recipient(), now).is_ok());
        let shown = format!(
            "{:?}",
            Opened {
                key: Box::new(Zeroizing::new([0x5e; 32])),
                checkpoint: fresh(),
                issued_at: 1,
                min_height: 2,
                connector: Some(Zeroizing::new(vec![0x5e; 32])),
            }
        );
        assert!(!shown.contains("94"), "{shown}");
    }

    /// Wiązanie usługi na najem `lease`, usługę manifestu `echo` i skrót konfiguracji `config`, jak je
    /// zapisuje łańcuch, bez dowodu (localnet), podpisane bieżącym kluczem tożsamości.
    fn serving_echo(
        lease: &aura_chain_sdk::cell::lease::Lease,
        config: [u8; 32],
    ) -> aura_chain_sdk::binding::Serving {
        use buffa::Message as _;

        let entry = aura_chain_sdk::proto::aura::catalog::v1::Binding {
            lease: lease.to_string(),
            manifest_service: "echo".to_owned(),
            guard_config_hash: config.to_vec(),
            sequence: 1,
            mirrorboards_chain_id: "mirrorboards-localnet".to_owned(),
            key: vec![2; 33],
            ..Default::default()
        }
        .encode_to_vec();
        aura_chain_sdk::binding::unproven(1, &entry)
            .unwrap()
            .serving("mirrorboards-localnet", &[2; 33])
            .unwrap()
    }

    /// Pakiet z sekretami `secrets` od nadawcy [`SENDER`] dla oferty z kluczem `public` komórki
    /// najmu i usługi `service`, z raportem dev.
    fn sealed(public: [u8; 32], service: &Service, secrets: &[(&str, &[u8])]) -> Vec<u8> {
        use aura_chain_sdk::cell::quote::{DEV_MAGIC, Isolation, LOCALNET_CHAIN_ID, Quote};
        use aura_chain_sdk::cell::report_data::secrets_data;
        use aura_chain_sdk::secrets::{Cell, Offer, Secrets, Terms, seal_for_cell};
        use base64::Engine as _;
        use mirrorboards_chain_sdk::envelope::Suite;

        let lease = recipient().lease;
        let nonce = [3; 64];
        let data = secrets_data(&lease, service, Suite::One, &public, &nonce);
        let offer = Offer {
            quote: Quote {
                report: base64::engine::general_purpose::STANDARD
                    .encode([&DEV_MAGIC[..], &data[..]].concat()),
                cert_chain: String::new(),
                tee_platform: "dev".to_owned(),
                auxblob: String::new(),
                tls_bound: false,
            },
            hpke_key: public,
        };
        let mut sealed_secrets = Secrets::new();
        for (name, value) in secrets {
            sealed_secrets
                .insert(name, Zeroizing::new(value.to_vec()))
                .unwrap();
        }
        let recipient = recipient();
        seal_for_cell(
            &Cell {
                lease: &lease,
                service,
                isolation: Isolation::Tee,
                chain_id: LOCALNET_CHAIN_ID,
            },
            &aura_chain_sdk::binding::ManifestService::parse("echo").unwrap(),
            &serving_echo(&lease, recipient.config_hash),
            &nonce,
            &offer,
            &Terms {
                epoch: recipient.epoch,
                issued_at: 7,
                min_height: 9,
                config: recipient.config_hash,
            },
            &sealed_secrets,
            &ed25519_consensus::SigningKey::from(SENDER_SEED),
            &mut SystemRandom,
        )
        .unwrap()
    }

    /// Ziarno klucza nadawcy pakietów z [`sealed`].
    const SENDER_SEED: [u8; 32] = [9; 32];

    fn cell_recipient() -> Recipient {
        Recipient {
            sender: SenderKey::from_bytes(
                ed25519_consensus::SigningKey::from(SENDER_SEED)
                    .verification_key()
                    .to_bytes(),
            )
            .unwrap(),
            ..recipient()
        }
    }

    /// Klucz komórki otwiera prawdziwy pakiet z SDK raz i podaje jego klucz stanu i warunki.
    #[test]
    fn a_cell_key_opens_a_real_package_once() {
        let offers = Offers::new(Arc::new(CellOpener { connector: false }));
        let now = Instant::now();
        let (public, _) = offers.for_quote(1, now).unwrap();
        let secrets: &[(&str, &[u8])] = &[
            (STATE_KEY_SECRET, &[0x5e; 32]),
            (CHECKPOINT_SECRET, &fresh().encode()),
        ];
        let package = sealed(public, &echo(), secrets);
        let (opened, opened_with) = offers.open(1, &package, &cell_recipient(), now).unwrap();
        assert_eq!(
            (
                **opened.key,
                opened.issued_at,
                opened.min_height,
                opened_with
            ),
            ([0x5e; 32], 7, 9, public)
        );
        assert_eq!(
            offers
                .open(1, &package, &cell_recipient(), now)
                .unwrap_err(),
            OpenRefusal::Kept(Package::NoOffer)
        );
    }

    /// Odmowa SDK oddaje klucz: pakiet dla innej usługi i pakiet od innego nadawcy go nie
    /// zużywają, więc pakiet właściwy otwiera się potem tym samym kluczem.
    #[test]
    fn a_refused_real_package_keeps_the_cell_key() {
        let offers = Offers::new(Arc::new(CellOpener { connector: false }));
        let now = Instant::now();
        let (public, _) = offers.for_quote(1, now).unwrap();
        let point = fresh().encode();
        let state_key: &[(&str, &[u8])] =
            &[(STATE_KEY_SECRET, &[0x5e; 32]), (CHECKPOINT_SECRET, &point)];
        let other = sealed(public, &Service::parse("mania/other").unwrap(), state_key);
        assert_eq!(
            offers.open(1, &other, &cell_recipient(), now).unwrap_err(),
            OpenRefusal::Kept(Package::RecipientGuard)
        );
        // Pakiet do innego klucza oferty (inny przebieg, stara oferta) to inna odmowa niż pakiet
        // dla innej usługi: nadawca ponawia go z nowym raportem.
        let elsewhere = sealed([0x77; 32], &echo(), state_key);
        assert_eq!(
            offers
                .open(1, &elsewhere, &cell_recipient(), now)
                .unwrap_err(),
            OpenRefusal::Kept(Package::RecipientKey)
        );
        let package = sealed(public, &echo(), state_key);
        assert_eq!(
            offers.open(1, &package, &recipient(), now).unwrap_err(),
            OpenRefusal::Kept(Package::Sender)
        );
        assert_eq!(
            offers
                .open(1, &[0; 16], &cell_recipient(), now)
                .unwrap_err(),
            OpenRefusal::Kept(Package::Format)
        );
        assert!(offers.open(1, &package, &cell_recipient(), now).is_ok());
    }

    /// Przy dwóch żywych ofertach pakiet dla jednej z nich z inną usługą to odmowa strażnika, nie
    /// klucza, bez względu na to, która oferta jest nowsza.
    #[test]
    fn a_package_for_another_guard_is_refused_as_such_with_two_offers() {
        let offers = Offers::new(Arc::new(CellOpener { connector: false }));
        let start = Instant::now();
        let (older, _) = offers.for_quote(1, start).unwrap();
        let late = start + OFFER_LIFETIME - OFFER_MARGIN + Duration::from_secs(1);
        let (newer, _) = offers.for_quote(1, late).unwrap();
        assert_ne!(older, newer);
        let point = fresh().encode();
        let state_key: &[(&str, &[u8])] =
            &[(STATE_KEY_SECRET, &[0x5e; 32]), (CHECKPOINT_SECRET, &point)];
        let other = Service::parse("mania/other").unwrap();
        for public in [older, newer] {
            let package = sealed(public, &other, state_key);
            assert_eq!(
                offers
                    .open(1, &package, &cell_recipient(), late)
                    .unwrap_err(),
                OpenRefusal::Kept(Package::RecipientGuard)
            );
        }
        let elsewhere = sealed([0x77; 32], &echo(), state_key);
        assert_eq!(
            offers
                .open(1, &elsewhere, &cell_recipient(), late)
                .unwrap_err(),
            OpenRefusal::Kept(Package::RecipientKey)
        );
    }

    /// Pakiet, który się otwiera, ale nie niesie klucza stanu z punktem kontrolnym, zużywa klucz: oferty go
    /// zapominają, a następny raport dostaje nowy.
    #[test]
    fn a_real_package_with_other_secrets_spends_the_cell_key() {
        let offers = Offers::new(Arc::new(CellOpener { connector: false }));
        let now = Instant::now();
        let (public, _) = offers.for_quote(1, now).unwrap();
        // Sam klucz stanu, bez punktu kontrolnego, też nie wystarcza.
        let package = sealed(public, &echo(), &[(STATE_KEY_SECRET, &[0x5e; 32])]);
        assert_eq!(
            offers
                .open(1, &package, &cell_recipient(), now)
                .unwrap_err(),
            OpenRefusal::Spent(Package::WrongSecrets)
        );
        let secrets: &[(&str, &[u8])] = &[
            (STATE_KEY_SECRET, &[0x5e; 32]),
            (CHECKPOINT_SECRET, &fresh().encode()),
        ];
        let state_key = sealed(public, &echo(), secrets);
        assert_eq!(
            offers
                .open(1, &state_key, &cell_recipient(), now)
                .unwrap_err(),
            OpenRefusal::Kept(Package::NoOffer)
        );
        let (next, _) = offers.for_quote(1, now).unwrap();
        assert_ne!(next, public);
    }

    /// Sekret łącznika bierze tylko komórka z łącznikiem i tylko razem z nim otwiera pakiet (FW-338).
    #[test]
    fn a_cell_takes_the_keys_of_a_connector_only_when_it_has_one() {
        let point = fresh().encode();
        let two: &[(&str, &[u8])] = &[(STATE_KEY_SECRET, &[0x5e; 32]), (CHECKPOINT_SECRET, &point)];
        let three = &[two, &[("connector", &[0x5f; 40])]].concat();
        for (connector, secrets, opens) in [
            (false, two, true),
            (false, &three[..], false),
            (true, two, false),
            (true, &three[..], true),
        ] {
            let offers = Offers::new(Arc::new(CellOpener { connector }));
            let now = Instant::now();
            let (public, _) = offers.for_quote(1, now).unwrap();
            let package = sealed(public, &echo(), secrets);
            let opened = offers.open(1, &package, &cell_recipient(), now);
            if opens {
                let (opened, _) = opened.unwrap();
                let part = opened.connector.map(|part| part.to_vec());
                assert_eq!(part, connector.then(|| vec![0x5f; 40]));
                assert_eq!(**opened.key, [0x5e; 32]);
            } else {
                assert_eq!(
                    opened.unwrap_err(),
                    OpenRefusal::Spent(Package::WrongSecrets)
                );
            }
        }
    }

    /// `Debug` klucza komórki pokazuje sam klucz publiczny.
    #[test]
    fn a_cell_key_shows_only_its_public_key() {
        let key = CellOpener { connector: true }.generate();
        let shown = format!("{key:?}");
        assert!(shown.starts_with("CellKey { public: "), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }
}
