//! Najem komórki, który `report_data` wiąże (FW-279).
//!
//! Operator podaje go w `AURA_CELL_LEASE` w formie `owner/dseq/gseq/oseq/provider`
//! (`LeaseID.String()` łańcucha), a komórka przyjmuje tylko tę jedną formę: pięć pól, liczby
//! dziesiętne bez znaku i bez zer wiodących, i najem, jaki przyjmuje łańcuch (`LeaseID.Validate`).
//! `owner` i `provider` to różne kanoniczne adresy bech32 z prefiksem [`ADDRESS_PREFIX`],
//! a `dseq`, `gseq` i `oseq` nie są zerem. Te same reguły ma `attestation.ParseLease` SDK Go;
//! oba sprawdzają odrzucone wektory `tests/report-data.json`.
//!
//! Najem w raporcie broni przed przekaźnikiem najemcy: raport komórki innego najmu nie przejdzie
//! za raport najmu, o który pyta klient. Przed providerem, który ustawia tę zmienną, nie broni:
//! przed pierwszym SNP albo TDX najem i polityka agenta Kata idą do initdata poda, a weryfikator
//! sprawdza HOSTDATA (SNP) albo MRCONFIGID (TDX) względem initdata, które sam odtwarza z najmu.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use thiserror::Error;

/// Prefiks adresów kont łańcucha aura.
pub const ADDRESS_PREFIX: &str = "akash";

/// Najdłuższy adres w kodowaniu najmu, którego długość ma jeden bajt.
const MAX_ADDRESS_LENGTH: usize = 255;

/// Najem, którego nie przyjmuje łańcuch albo którego tekst nie ma jedynej formy.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("not a lease of the chain: {0}")]
pub struct LeaseError(String);

/// Najem łańcucha.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    owner: String,
    dseq: u64,
    gseq: u32,
    oseq: u32,
    provider: String,
}

impl Lease {
    /// Czyta najem z tekstu `owner/dseq/gseq/oseq/provider`.
    pub fn parse(text: &str) -> Result<Lease, LeaseError> {
        let fields: Vec<&str> = text.split('/').collect();
        let [owner, dseq, gseq, oseq, provider] = fields.as_slice() else {
            return Err(LeaseError(format!(
                "{} fields, not owner/dseq/gseq/oseq/provider",
                fields.len()
            )));
        };

        let lease = Lease {
            owner: address("owner", owner)?,
            dseq: sequence("dseq", dseq)?,
            gseq: sequence("gseq", gseq)?,
            oseq: sequence("oseq", oseq)?,
            provider: address("provider", provider)?,
        };
        if lease.owner == lease.provider {
            return Err(LeaseError("the owner is the provider".to_owned()));
        }

        Ok(lease)
    }

    /// Bajty najmu w `report_data`: `u8 len(owner) ‖ owner ‖ u64be dseq ‖ u32be gseq ‖ u32be oseq
    /// ‖ u8 len(provider) ‖ provider`. Każde pole ma stałą długość albo długość przed sobą, więc
    /// dwa najmy nigdy nie dają tych samych bajtów.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + self.owner.len() + 8 + 4 + 4 + 1 + self.provider.len());
        out.push(u8::try_from(self.owner.len()).expect("an address of at most 255 bytes"));
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&self.dseq.to_be_bytes());
        out.extend_from_slice(&self.gseq.to_be_bytes());
        out.extend_from_slice(&self.oseq.to_be_bytes());
        out.push(u8::try_from(self.provider.len()).expect("an address of at most 255 bytes"));
        out.extend_from_slice(self.provider.as_bytes());

        out
    }
}

/// Tekst najmu w jego jedynej formie.
impl std::fmt::Display for Lease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}/{}/{}/{}/{}",
            self.owner, self.dseq, self.gseq, self.oseq, self.provider
        )
    }
}

/// Liczba dziesiętna od 1, bez znaku i bez zera wiodącego, w zakresie typu.
fn sequence<T: std::str::FromStr>(field: &str, text: &str) -> Result<T, LeaseError> {
    let bytes = text.as_bytes();
    // Pierwsza cyfra od 1 odrzuca znak i zero wiodące; `parse` każdy inny znak.
    if bytes
        .first()
        .is_none_or(|first| !(b'1'..=b'9').contains(first))
    {
        return Err(LeaseError(format!(
            "{field} {text:?} is not a number from 1 without a leading zero"
        )));
    }

    text.parse()
        .map_err(|_| LeaseError(format!("{field} {text:?} is out of range")))
}

/// Kanoniczny adres bech32 z prefiksem [`ADDRESS_PREFIX`]: małe litery, poprawna suma kontrolna
/// (bech32, nie bech32m), od 1 do 255 bajtów danych, najwyżej 255 znaków i tekst, który daje
/// ponowne zakodowanie jego bajtów.
fn address(field: &str, text: &str) -> Result<String, LeaseError> {
    let refuse = |why: String| LeaseError(format!("{field}: {why}"));

    if text.is_empty() || text.len() > MAX_ADDRESS_LENGTH {
        return Err(refuse(format!(
            "{} characters, not 1 to {MAX_ADDRESS_LENGTH}",
            text.len()
        )));
    }

    let checked =
        CheckedHrpstring::new::<Bech32>(text).map_err(|error| refuse(error.to_string()))?;

    let data: Vec<u8> = checked.byte_iter().collect();
    if data.is_empty() || data.len() > MAX_ADDRESS_LENGTH {
        return Err(refuse(format!(
            "{} bytes of data, not 1 to {MAX_ADDRESS_LENGTH}",
            data.len()
        )));
    }

    // Dekoder odrzuca znaki spoza bech32; tekst bajtów pod ADDRESS_PREFIX, małymi literami, musi być
    // samym adresem, co odrzuca też inny przedrostek i wielkie litery.
    let prefix = Hrp::parse(ADDRESS_PREFIX).expect("the prefix of the chain");
    match bech32::encode::<Bech32>(prefix, &data) {
        Ok(again) if again == text => Ok(text.to_owned()),
        _ => Err(refuse(format!(
            "{text:?} is not the canonical text of its bytes under {ADDRESS_PREFIX:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/report-data.json")).unwrap()
    }

    /// Najmy wektorów czyta, wypisuje i koduje jak SDK Go.
    #[test]
    fn the_leases_of_the_vectors_parse_and_encode_as_in_go() {
        for vector in vectors()["vectors"].as_array().unwrap() {
            let text = vector["lease_text"].as_str().unwrap();
            let lease = Lease::parse(text).unwrap();
            let parts = &vector["lease"];
            assert_eq!(
                lease,
                Lease {
                    owner: parts["owner"].as_str().unwrap().to_owned(),
                    dseq: parts["dseq"].as_str().unwrap().parse().unwrap(),
                    gseq: parts["gseq"].as_str().unwrap().parse().unwrap(),
                    oseq: parts["oseq"].as_str().unwrap().parse().unwrap(),
                    provider: parts["provider"].as_str().unwrap().to_owned(),
                }
            );
            assert_eq!(lease.to_string(), text);

            let encoded: String = lease.encode().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(encoded, vector["lease_bytes"].as_str().unwrap(), "{text}");
        }
    }

    /// Każdy odrzucony tekst najmu z wektorów komórka odrzuca, tak jak SDK Go.
    #[test]
    fn the_rejected_leases_of_the_vectors_are_refused() {
        let rejected = vectors()["rejected"].as_array().unwrap().clone();
        assert!(rejected.len() >= 20, "{} rejected vectors", rejected.len());
        for vector in rejected {
            let text = vector["lease_text"].as_str().unwrap();
            assert!(
                Lease::parse(text).is_err(),
                "{}: {text:?} parsed",
                vector["why"]
            );
        }
    }
}
