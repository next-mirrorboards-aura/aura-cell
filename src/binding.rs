//! Klucz TLS komórki i powiązanie raportu z nim.
//!
//! Komórka przy starcie tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat
//! podpisany nim samym.
//!
//! `report_data` raportu zawsze ma znacznik rodzaju (FW-279): bez `bind_tls` to
//! [`nonce_data`], SHA-512(`aura-cell/v1/nonce` ‖ nonce), a z `bind_tls` [`tls_data`],
//! SHA-512(`aura-cell/v1/tls` ‖ SubjectPublicKeyInfo w DER ‖ nonce). Kto zna nonce, wie więc
//! z raportu z `bind_tls`, że klucz TLS jest w zaświadczonej maszynie, a raportu bez `bind_tls`
//! nie da się podać za wiązanie: nonce, który dzwoniący wybrał, trafia do raportu tylko pod
//! znacznikiem `nonce`.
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
use thiserror::Error;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// Błąd budowy klucza i certyfikatu.
#[derive(Debug, Error)]
pub enum BindingError {
    #[error("the key or the certificate: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("the TLS configuration: {0}")]
    Tls(#[from] rustls::Error),
}

/// Klucz TLS tego uruchomienia z certyfikatem.
pub struct Binding {
    spki: Vec<u8>,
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

        Ok(Binding {
            spki: key.subject_public_key_info(),
            certificate: certificate.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        })
    }

    /// SubjectPublicKeyInfo klucza w DER, jak go podaje `/info`.
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// Certyfikat w DER.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// `report_data` raportu związanego z kluczem dla `nonce`: [`tls_data`] tego klucza.
    pub fn bound(&self, nonce: &[u8; 64]) -> [u8; 64] {
        tls_data(&self.spki, nonce)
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

/// `report_data` raportu bez wiązania z TLS: SHA-512([`NONCE_TAG`] ‖ `nonce`).
pub fn nonce_data(nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(NONCE_TAG);
    hash.update(nonce);

    hash.finalize().into()
}

/// `report_data` raportu związanego z kluczem: SHA-512([`TLS_TAG`] ‖ `spki` ‖ `nonce`). SPKI
/// klucza P-384 ma zawsze 120 bajtów, a nonce 64, więc złożenie jest jednoznaczne.
pub fn tls_data(spki: &[u8], nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(TLS_TAG);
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
        assert_eq!(
            binding.spki().len(),
            120,
            "the SubjectPublicKeyInfo of a P-384 key"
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
        assert_eq!(vectors.len(), 5);
        for vector in vectors {
            let nonce: [u8; 64] = hex(vector["nonce"].as_str().unwrap()).try_into().unwrap();
            let want = hex(vector["report_data"].as_str().unwrap());
            let got = match vector["kind"].as_str().unwrap() {
                "nonce" => nonce_data(&nonce),
                "tls" => tls_data(&hex(vector["spki"].as_str().unwrap()), &nonce),
                kind => panic!("a vector of kind {kind}"),
            };
            assert_eq!(got.as_slice(), want.as_slice(), "{vector}");
        }
    }

    #[test]
    fn the_binding_of_a_cell_is_the_tls_data_of_its_key() {
        let binding = Binding::generate().unwrap();
        let nonce = [9; 64];
        assert_eq!(binding.bound(&nonce), tls_data(binding.spki(), &nonce));
        assert_ne!(tls_data(b"key", &nonce), tls_data(b"kex", &nonce));
    }
}
