//! Łącze `serve` ↔ strażnik w komórce (plan K17 S4 v2): ramki, które idą gniazdem
//! `SOCK_SEQPACKET` od nadzorcy (jedna ramka to jeden datagram, więc dziecko, które padnie
//! w połowie, nie zostawia ułamka ramki).
//!
//! `serve` otwiera pakiet sekretów sam (FW-183: klucze HPKE i pakiet są poza strażnikiem)
//! i podaje strażnikowi tylko klucz stanu i punkt kontrolny z warunkami pakietu i odbiorcą, dla
//! którego go otworzył ([`Deliver`]); strażnik porównuje odbiorcę z własną konfiguracją (M1 przeglądu
//! kodu S4). Strażnik odpowiada na każdą dostawę ([`Answer`] z tym samym id) i sam, bez pytania, wypycha swój stan i dane,
//! z których `serve` składa raport i odbiorcę pakietu ([`Ready`]): nazwa usługi, skrót
//! konfiguracji, najem, klucz nadawcy i epoka. Powodu stanu łącze nie niesie: zostaje
//! w dzienniku strażnika (N2).
//!
//! Ramka: `u8` [`VERSION`] ‖ `u8` rodzaj ‖ treść, wszystkie liczby big-endian, najwyżej
//! [`MAX_FRAME`] bajtów. Czytanie jest ścisłe: nieznana wersja, rodzaj albo wynik, zła długość,
//! bajty po treści, tekst spoza UTF-8, najem spoza jego jedynej formy, nazwa, która nie jest
//! nazwą usługi (FW-101), i klucz nadawcy, którego komórka nie przyjmuje, to [`LinkError`].
//! Najem, usługa i klucz nadawcy mają typy SDK aury, te same, którymi `serve` otwiera pakiet.
//!
//! | rodzaj | kierunek | treść |
//! |---|---|---|
//! | 1 `Deliver` | `serve` → strażnik | id (16 B) ‖ klucz stanu (32 B) ‖ u64 epoka ‖ u64 czas podpisu ‖ u64 najmniejsza wysokość ‖ skrót (32 B) ‖ nadawca (32 B) ‖ klucz HPKE (32 B) ‖ u8 długość ‖ punkt kontrolny (`aura.cell.v1.Checkpoint`) ‖ u8 długość ‖ usługa ‖ u16 długość ‖ najem |
//! | 2 `Answer` | strażnik → `serve` | id (16 B) ‖ u8 wynik ‖ dowód trzymania (32 B) albo u8 kod ‖ u16 długość ‖ tekst odmowy |
//! | 3 `Ready` | strażnik → `serve` | u8 stan ‖ u8 długość ‖ usługa ‖ skrót (32 B) ‖ u16 długość ‖ najem ‖ nadawca (32 B) ‖ u64 epoka |

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::Service;
use aura_chain_sdk::checkpoint;
use aura_chain_sdk::sender_key::SenderKey;
use thiserror::Error;
use zeroize::Zeroizing;

/// Wersja ramek łącza.
pub const VERSION: u8 = 2;

/// Najwięcej bajtów jednej ramki: największy [`Ready`] (usługa 65 B, najem z adresami po 255 B)
/// i największa odpowiedź z odmową mieszczą się z zapasem.
pub const MAX_FRAME: usize = 1024;

/// Najdłuższy tekst odmowy dostawy w bajtach UTF-8; dłuższy strażnik ucina przed wysłaniem.
pub const MAX_TEXT: usize = 512;

/// Najdłuższa nazwa usługi (FW-101: dwie etykiety po 32 znaki i ukośnik).
pub const MAX_SERVICE: usize = 65;

const DELIVER: u8 = 1;
const ANSWER: u8 = 2;
const READY: u8 = 3;

const ACCEPTED: u8 = 0;
const ALREADY_HELD: u8 = 1;
const REFUSED: u8 = 2;

/// Id dostawy: 128 losowych bitów, więc odpowiedź sprzed restartu którejś strony nie trafi
/// w pytanie nowej (M2 przeglądu planu S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameId(pub [u8; 16]);

impl FrameId {
    /// Nowe losowe id.
    pub fn random() -> Self {
        let mut id = [0; 16];
        getrandom::fill(&mut id).expect("the system has randomness");
        Self(id)
    }
}

/// Klucz stanu z otwartego pakietu dla strażnika, warunki pakietu i odbiorca, dla którego
/// `serve` go otworzył. `Debug` nie pokazuje klucza.
#[derive(PartialEq, Eq)]
pub struct Deliver {
    /// Id dostawy, które wraca w odpowiedzi.
    pub id: FrameId,
    /// Klucz stanu, na stercie, czyszczony przy zwolnieniu.
    pub key: Box<Zeroizing<[u8; 32]>>,
    /// Epoka klucza pakietów odbiorcy.
    pub epoch: u64,
    /// Czas podpisu pakietu, sekundy Unix.
    pub issued_at: u64,
    /// Najmniejsza wysokość aury z pakietu.
    pub min_height: u64,
    /// Skrót jawnej konfiguracji strażnika odbiorcy.
    pub config_hash: [u8; 32],
    /// Klucz nadawcy, którego podpis odbiorca przyjął (Ed25519).
    pub sender: SenderKey,
    /// Klucz HPKE komórki, którym `serve` otworzył pakiet.
    pub hpke: [u8; 32],
    /// Świeży punkt kontrolny aury z pakietu (FW-332).
    pub checkpoint: checkpoint::Delivered,
    /// Pełna nazwa usługi odbiorcy.
    pub service: Service,
    /// Najem odbiorcy.
    pub lease: Lease,
}

impl std::fmt::Debug for Deliver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Deliver")
            .field("id", &self.id)
            .field("epoch", &self.epoch)
            .field("issued_at", &self.issued_at)
            .field("min_height", &self.min_height)
            .field("checkpoint", &self.checkpoint)
            .field("service", &self.service)
            .field("lease", &self.lease)
            .finish_non_exhaustive()
    }
}

/// Wynik dostawy u strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Ta dostawa dała strażnikowi klucz stanu; dowód trzymania klucza dla klucza HPKE dostawy.
    Accepted {
        /// HMAC-SHA256(klucz stanu, `aura-cell/v1/held` ‖ klucz HPKE).
        held: [u8; 32],
    },
    /// Strażnik ma już klucz i obsługuje; dowód jak przy [`Outcome::Accepted`].
    AlreadyHeld {
        /// HMAC-SHA256(klucz stanu, `aura-cell/v1/held` ‖ klucz HPKE).
        held: [u8; 32],
    },
    /// Odmowa z nazwanym kodem i tekstem dla nadawcy.
    Refused {
        /// Kod odmowy.
        code: RefusalCode,
        /// Tekst odmowy, najwyżej [`MAX_TEXT`] bajtów.
        text: String,
    },
}

/// Kod odmowy dostawy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    /// Pakiet podpisany za daleko po zegarze strażnika (FW-309).
    IssuedLater,
    /// Strażnik ma już klucz i nie obsługuje.
    KeyHeld,
    /// Pakiet otwarty dla innego odbiorcy niż ten strażnik; tekst nazywa pole.
    NotForThisGuard,
}

impl RefusalCode {
    /// Wszystkie kody.
    pub const ALL: [Self; 3] = [Self::IssuedLater, Self::KeyHeld, Self::NotForThisGuard];

    /// Nazwa kodu w odpowiedzi `/secrets`.
    pub fn name(self) -> &'static str {
        match self {
            Self::IssuedLater => "issued_later",
            Self::KeyHeld => "key_held",
            Self::NotForThisGuard => "not_for_this_guard",
        }
    }

    fn byte(self) -> u8 {
        match self {
            Self::IssuedLater => 1,
            Self::KeyHeld => 2,
            Self::NotForThisGuard => 3,
        }
    }

    fn of(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::IssuedLater),
            2 => Some(Self::KeyHeld),
            3 => Some(Self::NotForThisGuard),
            _ => None,
        }
    }
}

/// Odpowiedź strażnika na dostawę o tym samym id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Id dostawy.
    pub id: FrameId,
    /// Wynik.
    pub outcome: Outcome,
}

/// Stan strażnika bez powodu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardStage {
    /// Czeka na klucz stanu.
    AwaitingSecrets,
    /// Ma klucz i wstaje.
    Starting,
    /// Obsługuje.
    Serving,
    /// Ma klucz, ale wiązanie usługi nie wskazuje tego strażnika (FW-316): nie obsługuje.
    Unbound,
    /// Odmawia wszystkiego do końca procesu.
    Refusing,
}

impl GuardStage {
    /// Każdy stan.
    pub const ALL: [GuardStage; 5] = [
        GuardStage::AwaitingSecrets,
        GuardStage::Starting,
        GuardStage::Serving,
        GuardStage::Unbound,
        GuardStage::Refusing,
    ];

    /// Nazwa stanu w `/info`.
    pub fn name(self) -> &'static str {
        match self {
            Self::AwaitingSecrets => "awaiting_secrets",
            Self::Starting => "starting",
            Self::Serving => "serving",
            Self::Unbound => "unbound",
            Self::Refusing => "refusing",
        }
    }

    fn byte(self) -> u8 {
        match self {
            Self::AwaitingSecrets => 0,
            Self::Starting => 1,
            Self::Serving => 2,
            Self::Refusing => 3,
            Self::Unbound => 4,
        }
    }

    fn of(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::AwaitingSecrets),
            1 => Some(Self::Starting),
            2 => Some(Self::Serving),
            3 => Some(Self::Refusing),
            4 => Some(Self::Unbound),
            _ => None,
        }
    }
}

/// Stan strażnika i dane, z których `serve` składa raport sekretów i odbiorcę pakietu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// Stan strażnika.
    pub stage: GuardStage,
    /// Pełna nazwa usługi za strażnikiem (FW-101).
    pub service: Service,
    /// Skrót jawnej konfiguracji strażnika (FW-306).
    pub config_hash: [u8; 32],
    /// Najem, który strażnik czyta z `AURA_CELL_LEASE`.
    pub lease: Lease,
    /// Klucz podpisu nadawcy sekretów (Ed25519).
    pub sender: SenderKey,
    /// Epoka klucza pakietów sekretów (FW-208).
    pub epoch: u64,
}

/// Ramka od `serve` do strażnika.
#[derive(Debug, PartialEq, Eq)]
pub enum ToGuard {
    /// Dostawa klucza stanu.
    Deliver(Deliver),
}

/// Ramka od strażnika do `serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToServe {
    /// Odpowiedź na dostawę.
    Answer(Answer),
    /// Stan i dane strażnika; na stercie, bo klucz nadawcy z punktem krzywej jest kilka razy
    /// większy od odpowiedzi.
    Ready(Box<Ready>),
}

/// Ramka, której łącze nie przyjmuje.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LinkError {
    /// Ramka dłuższa niż [`MAX_FRAME`].
    #[error("the frame has {0} bytes, more than {MAX_FRAME}")]
    TooLong(usize),
    /// Ramka innej wersji.
    #[error("the frame is of version {0}, not {VERSION}")]
    Version(u8),
    /// Rodzaj ramki nieznany albo nie w tym kierunku.
    #[error("the frame is of kind {0}, which does not come this way")]
    Kind(u8),
    /// Treść niezgodna z rodzajem.
    #[error("the frame is malformed: {0}")]
    Malformed(&'static str),
}

/// Bajty ramki do strażnika; bufor z kluczem stanu jest czyszczony przy zwolnieniu.
pub fn encode_to_guard(frame: &ToGuard) -> Zeroizing<Vec<u8>> {
    let ToGuard::Deliver(deliver) = frame;
    // Pojemność z góry: bufor z kluczem nie rośnie, więc nie zostawia kopii przy realokacji.
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_FRAME));
    out.extend_from_slice(&[VERSION, DELIVER]);
    out.extend_from_slice(&deliver.id.0);
    out.extend_from_slice(deliver.key.as_slice());
    out.extend_from_slice(&deliver.epoch.to_be_bytes());
    out.extend_from_slice(&deliver.issued_at.to_be_bytes());
    out.extend_from_slice(&deliver.min_height.to_be_bytes());
    out.extend_from_slice(&deliver.config_hash);
    out.extend_from_slice(&deliver.sender.to_bytes());
    out.extend_from_slice(&deliver.hpke);
    let checkpoint = deliver.checkpoint.encode();
    out.push(u8::try_from(checkpoint.len()).expect("a checkpoint is shorter than 256 bytes"));
    out.extend_from_slice(&checkpoint);
    put_service(&mut out, &deliver.service);
    put_lease(&mut out, &deliver.lease);
    assert!(out.len() <= MAX_FRAME, "a frame fits in MAX_FRAME");
    out
}

fn put_service(out: &mut Vec<u8>, service: &Service) {
    let name = service.as_str();
    out.push(u8::try_from(name.len()).expect("a service name has at most MAX_SERVICE bytes"));
    out.extend_from_slice(name.as_bytes());
}

fn put_lease(out: &mut Vec<u8>, lease: &Lease) {
    let lease = lease.to_string();
    out.extend_from_slice(
        &u16::try_from(lease.len())
            .expect("a lease is shorter than 64 KiB")
            .to_be_bytes(),
    );
    out.extend_from_slice(lease.as_bytes());
}

/// Bajty ramki do `serve`. Tekst odmowy dłuższy niż [`MAX_TEXT`] jest ucinany na granicy znaku.
pub fn encode_to_serve(frame: &ToServe) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match frame {
        ToServe::Answer(answer) => {
            out.extend_from_slice(&[VERSION, ANSWER]);
            out.extend_from_slice(&answer.id.0);
            match &answer.outcome {
                Outcome::Accepted { held } => {
                    out.push(ACCEPTED);
                    out.extend_from_slice(held);
                }
                Outcome::AlreadyHeld { held } => {
                    out.push(ALREADY_HELD);
                    out.extend_from_slice(held);
                }
                Outcome::Refused { code, text } => {
                    let text = cut(text, MAX_TEXT);
                    out.push(REFUSED);
                    out.push(code.byte());
                    out.extend_from_slice(
                        &u16::try_from(text.len())
                            .expect("the text is cut to MAX_TEXT")
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(text.as_bytes());
                }
            }
        }
        ToServe::Ready(ready) => {
            out.extend_from_slice(&[VERSION, READY, ready.stage.byte()]);
            put_service(&mut out, &ready.service);
            out.extend_from_slice(&ready.config_hash);
            put_lease(&mut out, &ready.lease);
            out.extend_from_slice(&ready.sender.to_bytes());
            out.extend_from_slice(&ready.epoch.to_be_bytes());
        }
    }
    assert!(out.len() <= MAX_FRAME, "a frame fits in MAX_FRAME");
    out
}

/// Ramka do strażnika z bajtów `bytes`.
pub fn decode_to_guard(bytes: &[u8]) -> Result<ToGuard, LinkError> {
    let mut reader = Reader::frame(bytes)?;
    match reader.u8()? {
        DELIVER => {
            let id = FrameId(reader.array()?);
            let mut key = Box::new(Zeroizing::new([0; 32]));
            key.copy_from_slice(reader.take(32)?);
            let deliver = Deliver {
                id,
                key,
                epoch: reader.u64()?,
                issued_at: reader.u64()?,
                min_height: reader.u64()?,
                config_hash: reader.array()?,
                sender: reader.sender()?,
                hpke: reader.array()?,
                checkpoint: reader.checkpoint()?,
                service: reader.service()?,
                lease: reader.lease()?,
            };
            reader.end()?;
            Ok(ToGuard::Deliver(deliver))
        }
        kind => Err(LinkError::Kind(kind)),
    }
}

/// Ramka do `serve` z bajtów `bytes`.
pub fn decode_to_serve(bytes: &[u8]) -> Result<ToServe, LinkError> {
    let mut reader = Reader::frame(bytes)?;
    let frame = match reader.u8()? {
        ANSWER => {
            let id = FrameId(reader.array()?);
            let outcome = match reader.u8()? {
                ACCEPTED => Outcome::Accepted {
                    held: reader.array()?,
                },
                ALREADY_HELD => Outcome::AlreadyHeld {
                    held: reader.array()?,
                },
                REFUSED => {
                    let code = RefusalCode::of(reader.u8()?)
                        .ok_or(LinkError::Malformed("an unknown refusal code"))?;
                    let length = usize::from(reader.u16()?);
                    if length > MAX_TEXT {
                        return Err(LinkError::Malformed("a refusal text longer than MAX_TEXT"));
                    }
                    let text = reader.text(length)?;
                    Outcome::Refused { code, text }
                }
                _ => return Err(LinkError::Malformed("an unknown outcome")),
            };
            ToServe::Answer(Answer { id, outcome })
        }
        READY => {
            let stage =
                GuardStage::of(reader.u8()?).ok_or(LinkError::Malformed("an unknown stage"))?;
            let service = reader.service()?;
            let config_hash = reader.array()?;
            let lease = reader.lease()?;
            ToServe::Ready(Box::new(Ready {
                stage,
                service,
                config_hash,
                lease,
                sender: reader.sender()?,
                epoch: reader.u64()?,
            }))
        }
        kind => return Err(LinkError::Kind(kind)),
    };
    reader.end()?;
    Ok(frame)
}

/// Najdłuższy początek `text` o najwyżej `most` bajtach, na granicy znaku.
fn cut(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Czytanie treści ramki po kolei.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Czytnik treści po sprawdzeniu długości i wersji.
    fn frame(bytes: &'a [u8]) -> Result<Self, LinkError> {
        if bytes.len() > MAX_FRAME {
            return Err(LinkError::TooLong(bytes.len()));
        }
        let mut reader = Self { rest: bytes };
        match reader.u8()? {
            VERSION => Ok(reader),
            version => Err(LinkError::Version(version)),
        }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], LinkError> {
        let (taken, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or(LinkError::Malformed("the frame ends early"))?;
        self.rest = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], LinkError> {
        Ok(self.take(N)?.try_into().expect("take gives N bytes"))
    }

    fn u8(&mut self) -> Result<u8, LinkError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, LinkError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, LinkError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn text(&mut self, length: usize) -> Result<String, LinkError> {
        std::str::from_utf8(self.take(length)?)
            .map(str::to_owned)
            .map_err(|_| LinkError::Malformed("a text not in UTF-8"))
    }

    /// Nazwa usługi: u8 długość od 1 do [`MAX_SERVICE`] ‖ nazwa usługi (FW-101).
    fn service(&mut self) -> Result<Service, LinkError> {
        let length = usize::from(self.u8()?);
        if length == 0 || length > MAX_SERVICE {
            return Err(LinkError::Malformed("a service name of 1 to 65 bytes"));
        }
        Service::parse(&self.text(length)?)
            .map_err(|_| LinkError::Malformed("not the name of a service"))
    }

    /// Klucz nadawcy: 32 bajty punktu, który komórka przyjmuje.
    fn sender(&mut self) -> Result<SenderKey, LinkError> {
        SenderKey::from_bytes(self.array()?)
            .map_err(|_| LinkError::Malformed("a sender key the cell does not take"))
    }

    /// Punkt kontrolny: u8 długość ‖ jedyny zapis punktu.
    fn checkpoint(&mut self) -> Result<checkpoint::Delivered, LinkError> {
        let length = usize::from(self.u8()?);
        checkpoint::Delivered::decode(self.take(length)?)
            .ok_or(LinkError::Malformed("a checkpoint not in its one form"))
    }

    /// Najem: u16 długość ‖ jedyna forma najmu.
    fn lease(&mut self) -> Result<Lease, LinkError> {
        let length = usize::from(self.u16()?);
        Lease::parse(&self.text(length)?)
            .map_err(|_| LinkError::Malformed("a lease not in its one form"))
    }

    fn end(&self) -> Result<(), LinkError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(LinkError::Malformed("bytes after the frame"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::tests::{SENDER, sender};

    const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";

    fn service(name: &str) -> Service {
        Service::parse(name).unwrap()
    }

    fn deliver() -> ToGuard {
        ToGuard::Deliver(Deliver {
            id: FrameId([1; 16]),
            key: Box::new(Zeroizing::new([0x5e; 32])),
            epoch: 7,
            issued_at: 1_766_300_000,
            min_height: 42,
            config_hash: [4; 32],
            sender: sender(),
            hpke: [0x4b; 32],
            checkpoint: crate::secrets::tests::fresh(),
            service: service("mania/echo"),
            lease: Lease::parse(LEASE).unwrap(),
        })
    }

    fn ready() -> Ready {
        Ready {
            stage: GuardStage::Starting,
            service: service("mania/echo"),
            config_hash: [4; 32],
            lease: Lease::parse(LEASE).unwrap(),
            sender: sender(),
            epoch: 7,
        }
    }

    /// Dostawa przechodzi tam i z powrotem w dokładnym układzie z opisu modułu, a `Debug` nie
    /// pokazuje klucza.
    #[test]
    fn a_delivery_round_trips_in_its_layout_without_showing_the_key() {
        let bytes = encode_to_guard(&deliver());
        let mut want = vec![2, 1];
        want.extend_from_slice(&[1; 16]);
        want.extend_from_slice(&[0x5e; 32]);
        want.extend_from_slice(&7_u64.to_be_bytes());
        want.extend_from_slice(&1_766_300_000_u64.to_be_bytes());
        want.extend_from_slice(&42_u64.to_be_bytes());
        want.extend_from_slice(&[4; 32]);
        want.extend_from_slice(&SENDER);
        want.extend_from_slice(&[0x4b; 32]);
        // `aura.cell.v1.Checkpoint`: wysokość 70 i skrót, bez podpisu.
        want.extend_from_slice(&[36, 0x08, 70, 0x12, 32]);
        want.extend_from_slice(&[7; 32]);
        want.push(10);
        want.extend_from_slice(b"mania/echo");
        want.extend_from_slice(&u16::try_from(LEASE.len()).unwrap().to_be_bytes());
        want.extend_from_slice(LEASE.as_bytes());
        assert_eq!(*bytes, want);
        let decoded = decode_to_guard(&bytes).unwrap();
        assert_eq!(decoded, deliver());
        let shown = format!("{decoded:?}");
        assert!(!shown.contains("94"), "{shown}");
    }

    /// Każda odpowiedź i stan przechodzą tam i z powrotem; tekst odmowy dłuższy niż limit jest
    /// ucięty na granicy znaku.
    #[test]
    fn answers_and_readiness_round_trip() {
        let frames = [
            ToServe::Answer(Answer {
                id: FrameId([2; 16]),
                outcome: Outcome::Accepted { held: [3; 32] },
            }),
            ToServe::Answer(Answer {
                id: FrameId([2; 16]),
                outcome: Outcome::AlreadyHeld { held: [3; 32] },
            }),
            ToServe::Answer(Answer {
                id: FrameId([2; 16]),
                outcome: Outcome::Refused {
                    code: RefusalCode::KeyHeld,
                    text: "the guard is starting".to_owned(),
                },
            }),
            ToServe::Ready(Box::new(ready())),
        ];
        for frame in frames {
            assert_eq!(decode_to_serve(&encode_to_serve(&frame)).unwrap(), frame);
        }
        for stage in GuardStage::ALL {
            let frame = ToServe::Ready(Box::new(Ready { stage, ..ready() }));
            assert_eq!(decode_to_serve(&encode_to_serve(&frame)).unwrap(), frame);
        }

        let long = ToServe::Answer(Answer {
            id: FrameId([2; 16]),
            outcome: Outcome::Refused {
                code: RefusalCode::IssuedLater,
                text: "ż".repeat(MAX_TEXT),
            },
        });
        let ToServe::Answer(Answer {
            outcome: Outcome::Refused { text, .. },
            ..
        }) = decode_to_serve(&encode_to_serve(&long)).unwrap()
        else {
            panic!("a refusal")
        };
        assert_eq!(text, "ż".repeat(MAX_TEXT / 2));
    }

    /// Największa ramka mieści się w [`MAX_FRAME`]: stan z usługą 65 B i najmem z najdłuższymi
    /// polami (adresy po 255 B, numery po 20 i 10 cyfr), dostawa z podpisanym punktem największej
    /// wysokości oraz odmowa z najdłuższym tekstem.
    #[test]
    fn the_largest_frames_fit() {
        let longest = service(&format!("{}/{}", "a".repeat(32), "a".repeat(32)));
        let frame = encode_to_serve(&ToServe::Ready(Box::new(Ready {
            service: longest.clone(),
            ..ready()
        })));
        let largest_lease = 255 + 1 + 20 + 1 + 10 + 1 + 10 + 1 + 255;
        assert!(frame.len() - LEASE.len() + largest_lease <= MAX_FRAME);
        let ToGuard::Deliver(deliver) = deliver();
        let frame = encode_to_guard(&ToGuard::Deliver(Deliver {
            service: longest,
            checkpoint: checkpoint::Delivered {
                height: u64::MAX,
                hash: [7; 32],
                operator_signature: Some([9; 64]),
            },
            ..deliver
        }));
        assert!(frame.len() - LEASE.len() + largest_lease <= MAX_FRAME);
        let refused = ToServe::Answer(Answer {
            id: FrameId([2; 16]),
            outcome: Outcome::Refused {
                code: RefusalCode::KeyHeld,
                text: "x".repeat(MAX_TEXT),
            },
        });
        assert!(encode_to_serve(&refused).len() <= MAX_FRAME);
    }

    /// Ramka, której łącze nie przyjmuje, ma nazwany powód: zła wersja, rodzaj spoza kierunku,
    /// brak bajtów, bajty po treści, nieznany wynik, kod i stan, zła długość nazwy, nazwa, która
    /// nie jest nazwą usługi, tekst spoza UTF-8, najem spoza jedynej formy, klucz nadawcy małego
    /// rzędu i ramka za długa.
    #[test]
    fn a_frame_out_of_its_form_is_refused() {
        let delivered = encode_to_guard(&deliver()).to_vec();
        let ready = encode_to_serve(&ToServe::Ready(Box::new(ready())));
        let refused = encode_to_serve(&ToServe::Answer(Answer {
            id: FrameId([2; 16]),
            outcome: Outcome::Refused {
                code: RefusalCode::KeyHeld,
                text: "ab".to_owned(),
            },
        }));
        let with = |bytes: &[u8], at: usize, byte: u8| {
            let mut bytes = bytes.to_vec();
            bytes[at] = byte;
            bytes
        };

        assert_eq!(
            decode_to_guard(&with(&delivered, 0, 1)),
            Err(LinkError::Version(1))
        );
        assert_eq!(decode_to_guard(&ready), Err(LinkError::Kind(READY)));
        assert_eq!(decode_to_serve(&delivered), Err(LinkError::Kind(DELIVER)));
        assert!(matches!(
            decode_to_guard(&delivered[..delivered.len() - 1]),
            Err(LinkError::Malformed(_))
        ));
        assert!(matches!(
            decode_to_guard(&[&delivered[..], &[0]].concat()),
            Err(LinkError::Malformed(_))
        ));
        assert!(matches!(
            decode_to_serve(&[&ready[..], &[0]].concat()),
            Err(LinkError::Malformed(_))
        ));
        // Wynik, kod odmowy i stan spoza znanych.
        assert!(matches!(
            decode_to_serve(&with(&refused, 18, 9)),
            Err(LinkError::Malformed(_))
        ));
        assert!(matches!(
            decode_to_serve(&with(&refused, 19, 9)),
            Err(LinkError::Malformed(_))
        ));
        assert!(matches!(
            decode_to_serve(&with(&ready, 2, 5)),
            Err(LinkError::Malformed(_))
        ));
        // Tekst odmowy spoza UTF-8 i dłuższy niż limit.
        let last = refused.len() - 1;
        assert!(matches!(
            decode_to_serve(&with(&refused, last, 0xff)),
            Err(LinkError::Malformed(_))
        ));
        let mut long = refused[..20].to_vec();
        long.extend_from_slice(&u16::try_from(MAX_TEXT + 1).unwrap().to_be_bytes());
        long.extend(std::iter::repeat_n(b'x', MAX_TEXT + 1));
        assert!(matches!(
            decode_to_serve(&long),
            Err(LinkError::Malformed(_))
        ));
        // Nazwa usługi pusta i za długa.
        assert!(matches!(
            decode_to_serve(&with(&ready, 3, 0)),
            Err(LinkError::Malformed(_))
        ));
        assert!(matches!(
            decode_to_serve(&with(&ready, 3, 66)),
            Err(LinkError::Malformed(_))
        ));
        // Nazwa z wielką literą: `Mania/echo`.
        assert_eq!(ready[4..14], *b"mania/echo");
        assert_eq!(
            decode_to_serve(&with(&ready, 4, b'M')),
            Err(LinkError::Malformed("not the name of a service"))
        );
        // Klucz nadawcy: punkt neutralny (małego rzędu) w stanie i w dostawie.
        let identity = |bytes: &[u8], at: usize| {
            let mut bytes = bytes.to_vec();
            assert_eq!(bytes[at..at + 32], SENDER);
            bytes[at..at + 32].copy_from_slice(&[[1].as_slice(), &[0; 31]].concat());
            bytes
        };
        let refused_sender = LinkError::Malformed("a sender key the cell does not take");
        assert_eq!(
            decode_to_serve(&identity(&ready, ready.len() - 40)).unwrap_err(),
            refused_sender
        );
        assert_eq!(
            decode_to_guard(&identity(&delivered, 2 + 16 + 32 + 24 + 32)).unwrap_err(),
            refused_sender
        );
        // Punkt kontrolny za długi, urwany i z obcym polem.
        let at = 2 + 16 + 32 + 24 + 32 + 32 + 32;
        assert_eq!(delivered[at], 36);
        let refused_checkpoint = LinkError::Malformed("a checkpoint not in its one form");
        for (place, byte) in [(at, 37), (at, 35), (at, 0), (at + 3, 0x22)] {
            assert_eq!(
                decode_to_guard(&with(&delivered, place, byte)).unwrap_err(),
                refused_checkpoint,
                "{place} {byte}"
            );
        }
        // Najem z zerem wiodącym w dseq.
        let at = ready
            .windows(3)
            .position(|window| window == b"/1/")
            .unwrap();
        assert!(matches!(
            decode_to_serve(&with(&ready, at + 1, b'0')),
            Err(LinkError::Malformed(_))
        ));
        assert_eq!(
            decode_to_serve(&vec![VERSION; MAX_FRAME + 1]),
            Err(LinkError::TooLong(MAX_FRAME + 1))
        );
    }
}
