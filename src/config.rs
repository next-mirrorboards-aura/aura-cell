//! Ustawienia komórki. Ustawia je operator w kontenerze, według klasy uruchomieniowej:
//!
//! - `AURA_CELL_DEV=1`: raport dev bez TEE (klasa `aura-dev-runc` localnetu);
//! - `AURA_CELL_MOUNT_CONFIGFS=1`: komórka montuje configfs, gdy go nie ma; operator daje wtedy
//!   kontenerowi `CAP_SYS_ADMIN` i tylko wtedy (zapas klasy TEE, gdy gość Kata nie podaje
//!   configfs kontenerowi).
//!
//! Każda inna wartość niż `1` jest błędem, tak samo oba ustawienia naraz.
//!
//! - `AURA_CELL_LEASE`: najem komórki (`owner/dseq/gseq/oseq/provider`, [`Lease::parse`]),
//!   wymagany: komórka bez najmu albo ze złym się nie uruchamia;
//! - `AURA_CELL_PORT`: port komórki, domyślnie [`crate::PORT`]; operator go nie ustawia, ustawiają
//!   go testy, które uruchamiają nadzorcę obok siebie. `0` to port od systemu: nadzorca zgłasza
//!   związany port w wierszu `holding the port` i podaje go częściom roboczym, a sonda odmawia,
//!   bo musi znać port ([`crate::ready::ReadyError::SystemPort`]).

use thiserror::Error;

use crate::lease::{Lease, LeaseError};

/// Skąd komórka bierze raport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Raport dev bez TEE.
    Dev,
    /// configfs-tsm jądra gościa; `mount` mówi, czy komórka ma sama zamontować configfs.
    Tsm { mount: bool },
}

/// Błąd ustawień.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{variable} is {value:?}; it is 1 or unset")]
    Value {
        variable: &'static str,
        value: String,
    },
    #[error("AURA_CELL_DEV and AURA_CELL_MOUNT_CONFIGFS together: a dev cell has no configfs")]
    Both,
    #[error("no AURA_CELL_LEASE: a cell is always of a lease")]
    NoLease,
    #[error("AURA_CELL_LEASE: {0}")]
    Lease(#[from] LeaseError),
    #[error("AURA_CELL_PORT is {0:?}; it is a port from 1 to 65535 in decimal, 0 or unset")]
    Port(String),
}

/// Czyta port komórki przez `lookup`; `0` to port od systemu.
pub fn port(lookup: impl Fn(&str) -> Option<String>) -> Result<u16, ConfigError> {
    let Some(text) = lookup("AURA_CELL_PORT") else {
        return Ok(crate::PORT);
    };

    match text.parse::<u16>() {
        Ok(0) if text == "0" => Ok(0),
        // Bez zera wiodącego i znaku.
        Ok(port) if !text.starts_with(['0', '+']) => Ok(port),
        _ => Err(ConfigError::Port(text)),
    }
}

/// Czyta najem komórki przez `lookup`.
pub fn lease(lookup: impl Fn(&str) -> Option<String>) -> Result<Lease, ConfigError> {
    let text = lookup("AURA_CELL_LEASE").ok_or(ConfigError::NoLease)?;

    Ok(Lease::parse(&text)?)
}

/// Czyta ustawienia przez `lookup` (w programie zmienne środowiska).
pub fn source(lookup: impl Fn(&str) -> Option<String>) -> Result<Source, ConfigError> {
    let dev = flag(&lookup, "AURA_CELL_DEV")?;
    let mount = flag(&lookup, "AURA_CELL_MOUNT_CONFIGFS")?;

    match (dev, mount) {
        (true, true) => Err(ConfigError::Both),
        (true, false) => Ok(Source::Dev),
        (false, mount) => Ok(Source::Tsm { mount }),
    }
}

fn flag(
    lookup: &impl Fn(&str) -> Option<String>,
    variable: &'static str,
) -> Result<bool, ConfigError> {
    match lookup(variable) {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(ConfigError::Value { variable, value }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(pairs: &[(&str, &str)]) -> Result<Source, ConfigError> {
        source(|name| {
            pairs
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    /// Port jest liczbą od 1 bez zer wiodących albo `0` (od systemu); bez zmiennej to port
    /// komórki.
    #[test]
    fn the_port_is_the_port_of_the_cell_or_a_number() {
        let lookup = |value: Option<&'static str>| {
            move |name: &str| {
                (name == "AURA_CELL_PORT")
                    .then(|| value.map(str::to_owned))
                    .flatten()
            }
        };
        assert_eq!(port(lookup(None)), Ok(crate::PORT));
        assert_eq!(port(lookup(Some("0"))), Ok(0));
        assert_eq!(port(lookup(Some("1"))), Ok(1));
        assert_eq!(port(lookup(Some("65535"))), Ok(65535));
        for bad in [
            "", "00", "+0", "08790", "+8790", "65536", "-1", " 8790", "8790 ", "x",
        ] {
            assert_eq!(
                port(lookup(Some(bad))),
                Err(ConfigError::Port(bad.to_owned())),
                "{bad:?}"
            );
        }
    }

    /// Najem jest wymagany i ma jedyną formę.
    #[test]
    fn the_lease_is_there_and_of_the_chain() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/report-data.json")).unwrap();
        let text = vectors["vectors"][0]["lease_text"].as_str().unwrap();

        let lookup = |value: Option<&str>| {
            let value = value.map(str::to_owned);
            move |name: &str| (name == "AURA_CELL_LEASE").then(|| value.clone()).flatten()
        };
        assert_eq!(
            lease(lookup(Some(text))).map(|lease| lease.to_string()),
            Ok(text.to_owned())
        );
        assert_eq!(lease(lookup(None)), Err(ConfigError::NoLease));
        assert!(matches!(
            lease(lookup(Some(&format!("{text}/0")))),
            Err(ConfigError::Lease(_))
        ));
        assert!(matches!(
            lease(lookup(Some(""))),
            Err(ConfigError::Lease(_))
        ));
    }

    #[test]
    fn the_settings_are_one_or_unset() {
        assert_eq!(read(&[]), Ok(Source::Tsm { mount: false }));
        assert_eq!(read(&[("AURA_CELL_DEV", "1")]), Ok(Source::Dev));
        assert_eq!(
            read(&[("AURA_CELL_MOUNT_CONFIGFS", "1")]),
            Ok(Source::Tsm { mount: true })
        );
        assert_eq!(
            read(&[("AURA_CELL_DEV", "1"), ("AURA_CELL_MOUNT_CONFIGFS", "1")]),
            Err(ConfigError::Both)
        );

        for value in ["true", "0", "", " 1", "1 ", "yes"] {
            for variable in ["AURA_CELL_DEV", "AURA_CELL_MOUNT_CONFIGFS"] {
                assert_eq!(
                    read(&[(variable, value)]),
                    Err(ConfigError::Value {
                        variable,
                        value: value.to_owned()
                    }),
                    "{variable}={value:?}"
                );
            }
        }
    }
}
