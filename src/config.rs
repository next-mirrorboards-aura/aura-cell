//! Ustawienia komórki. Ustawia je operator w kontenerze, według klasy uruchomieniowej:
//!
//! - `AURA_CELL_DEV=1`: raport dev bez TEE (klasa `aura-dev-runc` localnetu);
//! - `AURA_CELL_MOUNT_CONFIGFS=1`: komórka montuje configfs, gdy go nie ma; operator daje wtedy
//!   kontenerowi `CAP_SYS_ADMIN` i tylko wtedy (zapas klasy TEE, gdy gość Kata nie podaje
//!   configfs kontenerowi).
//!
//! Każda inna wartość niż `1` jest błędem, tak samo oba ustawienia naraz.

use thiserror::Error;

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
