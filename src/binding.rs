//! Klucz TLS komórki i powiązanie raportu z nim.
//!
//! Komórka przy starcie tworzy klucz ECDSA P-384, którego nigdy nie zapisuje, i certyfikat
//! podpisany nim samym.
//!
//! `report_data` raportu zawsze ma znacznik rodzaju i najem komórki (FW-279), według funkcji SDK
//! aury: bez `bind_tls` to [`nonce_data`](aura_chain_sdk::cell::report_data::nonce_data),
//! SHA-512(`aura-cell/v1/nonce` ‖ najem ‖ nonce), a z `bind_tls` [`tls_data`],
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

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::report_data::{SPKI_BYTES, tls_data};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKeyData,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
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

    fn lease(at: usize) -> Lease {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../aura-chain-sdk/aura/attestation/testdata/report-data.json"
        ))
        .unwrap();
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
    }
}
