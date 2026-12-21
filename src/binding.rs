//! Klucz TLS komórki i powiązanie raportu z nim.
//!
//! Komórka przy starcie tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat
//! podpisany nim samym.
//!
//! `report_data` raportu zawsze ma znacznik rodzaju i najem komórki (FW-279): bez `bind_tls` to
//! [`nonce_data`], SHA-512(`aura-cell/v1/nonce` ‖ najem ‖ nonce), a z `bind_tls` [`tls_data`],
//! SHA-512(`aura-cell/v1/tls` ‖ najem ‖ SubjectPublicKeyInfo w DER ‖ nonce), z najmem
//! w kodowaniu [`Lease::encode`]. Kto zna nonce, wie więc z raportu z `bind_tls`, że klucz TLS
//! jest w zaświadczonej maszynie, a raportu bez `bind_tls` nie da się podać za wiązanie: nonce,
//! który dzwoniący wybrał, trafia do raportu tylko pod znacznikiem `nonce`. Raport komórki innego
//! najmu nie przejdzie za raport najmu, o który pyta klient.
//!
//! Zaufanie niesie wyłącznie raport: klient przypina klucz (SPKI), który raport wiąże z jego
//! nonce, i sprawdza, że serwer w uzgodnieniu TLS ma ten klucz. Ważności, wystawcy ani nazwy
//! certyfikatu nie sprawdza. Dlatego certyfikat nie kończy się nigdy (`notAfter`
//! 99991231235959Z, czyli brak daty końca według RFC 5280 4.1.2.5) i nie jest odnawiany: klucz
//! żyje tyle co proces.

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKeyData,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha512};

use crate::lease::Lease;
use thiserror::Error;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// Błąd budowy klucza i certyfikatu.
#[derive(Debug, Error)]
pub enum BindingError {
    #[error("the key or the certificate: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("the TLS configuration: {0}")]
    Tls(#[from] rustls::Error),
    #[error("a SubjectPublicKeyInfo of {0} bytes, not the {SPKI_BYTES} of a P-384 key")]
    Spki(usize),
}

/// Długość SubjectPublicKeyInfo klucza P-384 w DER: klucza TLS każdej komórki.
pub const SPKI_BYTES: usize = 120;

/// Klucz TLS tego uruchomienia z certyfikatem.
pub struct Binding {
    spki: [u8; SPKI_BYTES],
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

/// Bez klucza prywatnego: ten nie trafia do dziennika.
impl std::fmt::Debug for Binding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Binding")
            .field("spki", &self.spki)
            .finish_non_exhaustive()
    }
}

impl Binding {
    /// Nowy klucz i certyfikat.
    pub fn generate() -> Result<Binding, BindingError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;

        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "aura-cell");
        params.not_before = OffsetDateTime::now_utc();
        params.not_after = no_end();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let certificate = params.self_signed(&key)?;

        let spki = key.subject_public_key_info();
        Ok(Binding {
            spki: spki
                .as_slice()
                .try_into()
                .map_err(|_| BindingError::Spki(spki.len()))?,
            certificate: certificate.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        })
    }

    /// SubjectPublicKeyInfo klucza w DER, jak go podaje `/info`.
    pub fn spki(&self) -> &[u8; SPKI_BYTES] {
        &self.spki
    }

    /// Certyfikat w DER.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// `report_data` raportu komórki najmu `lease` związanego z kluczem dla `nonce`:
    /// [`tls_data`] tego klucza.
    pub fn bound(&self, lease: &Lease, nonce: &[u8; 64]) -> [u8; 64] {
        tls_data(lease, &self.spki, nonce)
    }

    /// Konfiguracja serwera TLS z tym kluczem: dostawca aws-lc-rs, TLS 1.2 i 1.3, ALPN tylko
    /// `http/1.1`. Klient, który prosi wyłącznie o inny protokół (np. h2), dostaje błąd
    /// uzgodnienia, a nie ciche zejście do HTTP/1.1.
    pub fn server_config(&self) -> Result<ServerConfig, BindingError> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let mut config = ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![self.certificate.clone()],
                PrivateKeyDer::Pkcs8(self.key.clone_key()),
            )?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(config)
    }
}

/// Znacznik `report_data` raportu bez wiązania z TLS (FW-279).
pub const NONCE_TAG: &[u8] = b"aura-cell/v1/nonce";

/// Znacznik `report_data` raportu związanego z kluczem TLS (FW-279).
pub const TLS_TAG: &[u8] = b"aura-cell/v1/tls";

/// Znacznik `report_data` raportu związanego z kluczem HPKE, którym komórka przyjmuje sekrety
/// usługi (FW-304).
pub const SECRETS_TAG: &[u8] = b"aura-cell/v1/secrets";

/// `report_data` raportu komórki najmu `lease`, która przyjmuje sekrety usługi `service` (nazwa
/// łańcucha Mirrorboards według FW-101, np. `mania/echo`, najwyżej 65 bajtów) kluczem HPKE
/// `hpke_key` (X25519) zestawu algorytmów `suite` (FW-209): SHA-512([`SECRETS_TAG`] ‖ najem ‖
/// u8 len(service) ‖ service ‖ u64be suite ‖ `hpke_key` ‖ `nonce`). Najem i usługa niosą własne
/// długości, a reszta ma stałe, więc złożenie jest jednoznaczne. Te same bajty liczy
/// `attestation.SecretsData` SDK Go i moduł `cell` SDK aury w Rust.
pub fn secrets_data(
    lease: &Lease,
    service: &str,
    suite: u64,
    hpke_key: &[u8; 32],
    nonce: &[u8; 64],
) -> [u8; 64] {
    let length = u8::try_from(service.len()).expect("the name of a service of at most 65 bytes");

    let mut hash = Sha512::new();
    hash.update(SECRETS_TAG);
    hash.update(lease.encode());
    hash.update([length]);
    hash.update(service.as_bytes());
    hash.update(suite.to_be_bytes());
    hash.update(hpke_key);
    hash.update(nonce);

    hash.finalize().into()
}

/// `report_data` raportu komórki najmu `lease` bez wiązania z TLS: SHA-512([`NONCE_TAG`] ‖
/// najem ‖ `nonce`).
pub fn nonce_data(lease: &Lease, nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(NONCE_TAG);
    hash.update(lease.encode());
    hash.update(nonce);

    hash.finalize().into()
}

/// `report_data` raportu komórki najmu `lease` związanego z kluczem: SHA-512([`TLS_TAG`] ‖ najem
/// ‖ `spki` ‖ `nonce`). Najem niesie własne długości, SPKI klucza P-384 ma zawsze [`SPKI_BYTES`]
/// bajtów, a nonce 64, więc złożenie jest jednoznaczne.
pub fn tls_data(lease: &Lease, spki: &[u8; SPKI_BYTES], nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(TLS_TAG);
    hash.update(lease.encode());
    hash.update(spki);
    hash.update(nonce);

    hash.finalize().into()
}

/// 9999-12-31 23:59:59 UTC: brak daty końca certyfikatu (RFC 5280 4.1.2.5).
fn no_end() -> OffsetDateTime {
    let day = Date::from_calendar_date(9999, Month::December, 31).expect("a calendar date");
    let second = Time::from_hms(23, 59, 59).expect("a time of day");

    PrimitiveDateTime::new(day, second).assume_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificate_never_ends() {
        let binding = Binding::generate().unwrap();
        let der = binding.certificate().as_ref();
        let generalized = b"\x18\x0f99991231235959Z";
        assert!(
            der.windows(generalized.len())
                .any(|window| window == generalized),
            "no notAfter of 99991231235959Z"
        );
    }

    #[test]
    fn the_certificate_carries_the_bound_key() {
        let binding = Binding::generate().unwrap();
        let der = binding.certificate().as_ref();
        assert!(
            der.windows(binding.spki().len())
                .any(|window| window == binding.spki())
        );
    }

    #[test]
    fn each_start_has_its_own_key() {
        assert_ne!(
            Binding::generate().unwrap().spki(),
            Binding::generate().unwrap().spki()
        );
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Wektory FW-279, te same, które sprawdza weryfikator SDK Go (jego kopia pliku musi być
    /// taka sama).
    #[test]
    fn the_report_data_is_that_of_the_known_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/report-data.json")).unwrap();
        let vectors = vectors["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 9);
        for vector in vectors {
            let lease = Lease::parse(vector["lease_text"].as_str().unwrap()).unwrap();
            let nonce: [u8; 64] = hex(vector["nonce"].as_str().unwrap()).try_into().unwrap();
            let want = hex(vector["report_data"].as_str().unwrap());
            let got = match vector["kind"].as_str().unwrap() {
                "nonce" => nonce_data(&lease, &nonce),
                "tls" => tls_data(
                    &lease,
                    &hex(vector["spki"].as_str().unwrap()).try_into().unwrap(),
                    &nonce,
                ),
                "secrets" => secrets_data(
                    &lease,
                    vector["service"].as_str().unwrap(),
                    vector["suite"].as_u64().unwrap(),
                    &hex(vector["hpke_key"].as_str().unwrap())
                        .try_into()
                        .unwrap(),
                    &nonce,
                ),
                kind => panic!("a vector of kind {kind}"),
            };
            assert_eq!(got.as_slice(), want.as_slice(), "{vector}");
        }
    }

    fn lease(at: usize) -> Lease {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/report-data.json")).unwrap();
        Lease::parse(vectors["vectors"][at]["lease_text"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn the_binding_of_a_cell_is_the_tls_data_of_its_key() {
        let binding = Binding::generate().unwrap();
        let nonce = [9; 64];
        let lease = lease(0);
        assert_eq!(
            binding.bound(&lease, &nonce),
            tls_data(&lease, binding.spki(), &nonce)
        );
        assert_ne!(
            tls_data(&lease, &[1; SPKI_BYTES], &nonce),
            tls_data(&lease, &[2; SPKI_BYTES], &nonce)
        );
    }

    /// Raport komórki jednego najmu nie jest raportem innego, w obu rodzajach.
    #[test]
    fn the_report_data_of_another_lease_is_another() {
        let nonce = [9; 64];
        let (one, other) = (lease(0), lease(2));
        assert_ne!(nonce_data(&one, &nonce), nonce_data(&other, &nonce));
        assert_ne!(
            tls_data(&one, &[7; 120], &nonce),
            tls_data(&other, &[7; 120], &nonce)
        );
        assert_ne!(
            secrets_data(&one, "mania/echo", 1, &[7; 32], &nonce),
            secrets_data(&other, "mania/echo", 1, &[7; 32], &nonce)
        );
    }
}
