//! Klucz TLS komórki i powiązanie raportu z nim.
//!
//! Komórka przy starcie tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat
//! podpisany nim samym. Raport z `bind_tls` niesie w `report_data`
//! SHA-512(SubjectPublicKeyInfo w DER ‖ nonce), więc kto zna nonce, wie z raportu, że klucz TLS
//! jest w zaświadczonej maszynie.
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

    /// `report_data` raportu związanego z kluczem dla `nonce`.
    pub fn bound(&self, nonce: &[u8; 64]) -> [u8; 64] {
        bound(&self.spki, nonce)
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

/// SHA-512(`spki` ‖ `nonce`).
pub fn bound(spki: &[u8], nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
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

    #[test]
    fn the_bound_report_data_hashes_the_key_and_then_the_nonce() {
        let nonce = [9; 64];
        let mut hash = Sha512::new();
        hash.update(b"key");
        hash.update(nonce);
        let want: [u8; 64] = hash.finalize().into();
        assert_eq!(bound(b"key", &nonce), want);
        assert_ne!(bound(b"key", &nonce), bound(b"kex", &nonce));
    }
}
