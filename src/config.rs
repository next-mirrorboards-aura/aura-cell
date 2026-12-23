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
//! - `AURA_CELL_MANIFEST_SERVICE`: usługa manifestu poda (etykieta
//!   `akash.network/manifest-service`); komórka tylko podaje ją strażnikowi, który porównuje ją
//!   z wiązaniem usługi (FW-316) i bez niej się nie uruchamia;
//! - `AURA_CELL_GUARD_MEMORY`: limit pamięci kontenera strażnika w bajtach; komórka tylko podaje go
//!   strażnikowi, który z niego liczy, ile trzyma naraz, i bez niego się nie uruchamia;
//! - `AURA_CELL_PORT`: port komórki, domyślnie [`crate::PORT`]; czyta go tylko build bez
//!   optymalizacji (`debug_assertions`), czyli testy, które uruchamiają nadzorcę obok siebie.
//!   Mierzony obraz (`image/`, `--release`) zawsze słucha na [`crate::PORT`]: operator ani provider
//!   nie przesunie portu, który potem zająłby najemca (M3 przeglądu planu K17 S5). `0` to port od
//!   systemu: nadzorca zgłasza związany port w wierszu `holding the ports` i podaje go dzieciom;
//! - `AURA_CELL_GUARD_PORT`: port strażnika, domyślnie [`crate::GUARD_PORT`]; tak samo tylko
//!   w buildzie testów, `0` to port od systemu;
//! - `AURA_CELL_PROBE_PORT`: port sondy, domyślnie [`crate::PROBE_PORT`]; tak samo tylko
//!   w buildzie testów, `0` to port od systemu;
//! - `AURA_CELL_POD_PROBES`: `1`, gdy port sondy ma przyjmować połączenia z samego poda (testy,
//!   które pytają z pętli zwrotnej); czyta ją tylko build testów (zła wartość kończy nadzorcę na
//!   starcie), a w komórce port sondy zawsze zamyka połączenia z poda;
//!
//! Dzieci nadzorcy dostają środowisko jawną listą ([`serve_environment`], [`guard_environment`]):
//! `serve` same `AURA_CELL_*` z portem komórki i portem sondy, które związał nadzorca, strażnik swoje
//! koperty, najem i usługę manifestu.

use std::ffi::{OsStr, OsString};

use thiserror::Error;

use aura_chain_sdk::cell::lease::{Lease, LeaseError};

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
    #[error("{variable} is {value:?}; it is a port from 1 to 65535 in decimal, 0 or unset")]
    Port {
        variable: &'static str,
        value: String,
    },
    #[error("{0} is set by the cell, not by its operator")]
    SetByTheCell(&'static str),
    #[error("AURA_CELL_POD_PROBES is {0:?}; it is 1 or unset")]
    PodProbes(String),
}

/// Czyta port komórki przez `lookup`; `0` to port od systemu.
pub fn port(lookup: impl Fn(&str) -> Option<String>) -> Result<u16, ConfigError> {
    port_of(&lookup, "AURA_CELL_PORT", crate::PORT)
}

/// Czyta port strażnika przez `lookup`; `0` to port od systemu.
pub fn guard_port(lookup: impl Fn(&str) -> Option<String>) -> Result<u16, ConfigError> {
    port_of(&lookup, "AURA_CELL_GUARD_PORT", crate::GUARD_PORT)
}

/// Czyta port sondy przez `lookup`; `0` to port od systemu.
pub fn probe_port(lookup: impl Fn(&str) -> Option<String>) -> Result<u16, ConfigError> {
    port_of(&lookup, "AURA_CELL_PROBE_PORT", crate::PROBE_PORT)
}

/// Czy port sondy przyjmuje połączenia z samego poda: w buildzie wydania nigdy.
#[cfg(not(debug_assertions))]
pub fn pod_probes(_lookup: impl Fn(&str) -> Option<String>) -> Result<bool, ConfigError> {
    Ok(false)
}

/// Czy port sondy przyjmuje połączenia z samego poda: w buildzie testów z `AURA_CELL_POD_PROBES=1`.
#[cfg(debug_assertions)]
pub fn pod_probes(lookup: impl Fn(&str) -> Option<String>) -> Result<bool, ConfigError> {
    match lookup("AURA_CELL_POD_PROBES") {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(value) => Err(ConfigError::PodProbes(value)),
    }
}

/// Port ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(not(debug_assertions))]
fn port_of(
    _lookup: &impl Fn(&str) -> Option<String>,
    _variable: &'static str,
    default: u16,
) -> Result<u16, ConfigError> {
    Ok(default)
}

/// Port ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(debug_assertions)]
fn port_of(
    lookup: &impl Fn(&str) -> Option<String>,
    variable: &'static str,
    default: u16,
) -> Result<u16, ConfigError> {
    let Some(value) = lookup(variable) else {
        return Ok(default);
    };

    match value.parse::<u16>() {
        Ok(0) if value == "0" => Ok(0),
        // Bez zera wiodącego i znaku.
        Ok(port) if !value.starts_with(['0', '+']) => Ok(port),
        _ => Err(ConfigError::Port { variable, value }),
    }
}

/// Przedrostki kopert strażnika: te same, które obejmuje skrót jego jawnej konfiguracji (FW-306).
pub const GUARD_PREFIXES: [&str; 3] = ["AURA_GUARD_", "KOREA_SERVER_", "KOREA_CALLER_"];

/// Adres, pod którym strażnik słucha w podzie: ustawia go komórka, więc wchodzi do skrótu
/// konfiguracji strażnika jako `[::]:<port strażnika>`.
pub const GUARD_LISTEN: &str = "KOREA_SERVER_LISTEN";

fn named(name: &OsStr, test: impl Fn(&str) -> bool) -> bool {
    name.to_str().is_some_and(test)
}

/// Środowisko `serve` ze środowiska nadzorcy `variables`: każda zmienna `AURA_CELL_*` poza portami,
/// `AURA_CELL_PORT` równe portowi `port` i `AURA_CELL_PROBE_PORT` równe portowi sondy `probe_port`,
/// które nadzorca związał.
pub fn serve_environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
    port: u16,
    probe_port: u16,
) -> Vec<(OsString, OsString)> {
    let mut environment: Vec<_> = variables
        .into_iter()
        .filter(|(name, _)| {
            named(name, |name| {
                name.starts_with("AURA_CELL_")
                    && name != "AURA_CELL_PORT"
                    && name != "AURA_CELL_GUARD_PORT"
                    && name != "AURA_CELL_PROBE_PORT"
            })
        })
        .collect();
    environment.push(("AURA_CELL_PORT".into(), port.to_string().into()));
    environment.push(("AURA_CELL_PROBE_PORT".into(), probe_port.to_string().into()));
    environment
}

/// Środowisko strażnika ze środowiska nadzorcy `variables`: każda zmienna z przedrostkiem
/// [`GUARD_PREFIXES`], `AURA_CELL_LEASE`, `AURA_CELL_MANIFEST_SERVICE` (usługa manifestu, którą
/// strażnik porównuje z wiązaniem usługi, FW-316) i `AURA_CELL_GUARD_MEMORY` (limit pamięci, z
/// którego strażnik liczy swoje granice); nadzorca dokłada [`guard_listen`], gdy związał
/// port.
/// Operator, który sam ustawia [`GUARD_LISTEN`], to błąd: adres strażnika zna tylko komórka.
pub fn guard_environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<Vec<(OsString, OsString)>, ConfigError> {
    let mut environment = Vec::new();
    for (name, value) in variables {
        if named(&name, |name| name == GUARD_LISTEN) {
            return Err(ConfigError::SetByTheCell(GUARD_LISTEN));
        }
        if named(&name, |name| {
            name == "AURA_CELL_LEASE"
                || name == "AURA_CELL_MANIFEST_SERVICE"
                || name == "AURA_CELL_GUARD_MEMORY"
                || GUARD_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        }) {
            environment.push((name, value));
        }
    }
    Ok(environment)
}

/// [`GUARD_LISTEN`] strażnika na porcie `port`.
pub fn guard_listen(port: u16) -> (OsString, OsString) {
    (GUARD_LISTEN.into(), format!("[::]:{port}").into())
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

    /// W buildzie wydania (mierzony obraz) porty są zawsze portami komórki, strażnika i sondy,
    /// cokolwiek mówi środowisko.
    #[cfg(not(debug_assertions))]
    #[test]
    fn a_release_build_listens_on_its_own_ports() {
        let set = |name: &str| (name.starts_with("AURA_CELL_")).then(|| "8080".to_owned());
        assert_eq!(port(set), Ok(crate::PORT));
        assert_eq!(guard_port(set), Ok(crate::GUARD_PORT));
        assert_eq!(probe_port(set), Ok(crate::PROBE_PORT));
        assert_eq!(pod_probes(|_| Some("1".to_owned())), Ok(false));
    }

    /// W buildzie testów port sondy przyjmuje sam pod tylko z `AURA_CELL_POD_PROBES=1`.
    #[cfg(debug_assertions)]
    #[test]
    fn the_pod_probes_only_with_one() {
        let lookup = |value: Option<&'static str>| {
            move |name: &str| {
                (name == "AURA_CELL_POD_PROBES")
                    .then(|| value.map(str::to_owned))
                    .flatten()
            }
        };
        assert_eq!(pod_probes(lookup(None)), Ok(false));
        assert_eq!(pod_probes(lookup(Some("1"))), Ok(true));
        for bad in ["", "0", "true", "01", " 1"] {
            assert_eq!(
                pod_probes(lookup(Some(bad))),
                Err(ConfigError::PodProbes(bad.to_owned())),
                "{bad:?}"
            );
        }
    }

    /// W buildzie testów port jest liczbą od 1 bez zer wiodących albo `0` (od systemu); bez
    /// zmiennej to port komórki, strażnika albo sondy, każdy ze swojej zmiennej.
    #[cfg(debug_assertions)]
    #[test]
    fn the_port_is_the_port_of_the_cell_or_a_number() {
        type Read = fn(&dyn Fn(&str) -> Option<String>) -> Result<u16, ConfigError>;
        let ports: [(&'static str, Read, u16); 3] = [
            ("AURA_CELL_PORT", |lookup| port(lookup), crate::PORT),
            (
                "AURA_CELL_GUARD_PORT",
                |lookup| guard_port(lookup),
                crate::GUARD_PORT,
            ),
            (
                "AURA_CELL_PROBE_PORT",
                |lookup| probe_port(lookup),
                crate::PROBE_PORT,
            ),
        ];
        for (variable, read, default) in ports {
            let lookup = |value: Option<&'static str>| {
                move |name: &str| {
                    (name == variable)
                        .then(|| value.map(str::to_owned))
                        .flatten()
                }
            };
            assert_eq!(read(&lookup(None)), Ok(default));
            assert_eq!(read(&lookup(Some("0"))), Ok(0));
            assert_eq!(read(&lookup(Some("1"))), Ok(1));
            assert_eq!(read(&lookup(Some("65535"))), Ok(65535));
            for bad in [
                "", "00", "+0", "08790", "+8790", "65536", "-1", " 8790", "8790 ", "x",
            ] {
                assert_eq!(
                    read(&lookup(Some(bad))),
                    Err(ConfigError::Port {
                        variable,
                        value: bad.to_owned()
                    }),
                    "{variable}={bad:?}"
                );
            }
        }
    }

    fn pairs(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    /// Nadzorca dzieli środowisko jawnie: `serve` nie widzi kopert strażnika ani zmiennych spoza
    /// komórki, a strażnik nie widzi ustawień `serve` (M1 przeglądu planu S4).
    #[test]
    fn each_child_gets_only_its_own_variables() {
        const DIGEST: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";
        use std::os::unix::ffi::OsStringExt as _;

        let mut supervisor = pairs(&[
            ("AURA_CELL_DEV", "1"),
            ("AURA_CELL_LEASE", "lease"),
            ("AURA_CELL_MANIFEST_SERVICE", "echo"),
            ("AURA_CELL_GUARD_MEMORY", "67108864"),
            ("AURA_CELL_PORT", "0"),
            ("AURA_CELL_GUARD_PORT", "0"),
            ("AURA_CELL_PROBE_PORT", "0"),
            ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("KOREA_SERVER_LOG", "info"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/token"),
            ("KOREA_OTHER", "x"),
            ("PATH", "/bin"),
            ("HOME", "/root"),
        ]);
        supervisor.push((
            OsString::from_vec(vec![0xff, b'A']),
            OsString::from("not UTF-8"),
        ));

        assert_eq!(
            serve_environment(supervisor.clone(), 8790, 792),
            pairs(&[
                ("AURA_CELL_DEV", "1"),
                ("AURA_CELL_LEASE", "lease"),
                ("AURA_CELL_MANIFEST_SERVICE", "echo"),
                ("AURA_CELL_GUARD_MEMORY", "67108864"),
                ("AURA_CELL_PORT", "8790"),
                ("AURA_CELL_PROBE_PORT", "792"),
            ])
        );
        assert_eq!(
            guard_environment(supervisor.clone()).unwrap(),
            pairs(&[
                ("AURA_CELL_LEASE", "lease"),
                ("AURA_CELL_MANIFEST_SERVICE", "echo"),
                ("AURA_CELL_GUARD_MEMORY", "67108864"),
                ("AURA_GUARD_WORKLOAD_DIGEST", DIGEST),
                ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
                ("KOREA_SERVER_LOG", "info"),
                ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/token"),
            ])
        );
        assert_eq!(
            guard_listen(791),
            ("KOREA_SERVER_LISTEN".into(), "[::]:791".into())
        );

        supervisor.extend(pairs(&[("KOREA_SERVER_LISTEN", "[::]:1")]));
        assert_eq!(
            guard_environment(supervisor),
            Err(ConfigError::SetByTheCell("KOREA_SERVER_LISTEN"))
        );
    }

    /// Najem jest wymagany i ma jedyną formę.
    #[test]
    fn the_lease_is_there_and_of_the_chain() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../aura-chain-sdk/aura/attestation/testdata/report-data.json"
        ))
        .unwrap();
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

    /// Zmienne, które komórka sama daje strażnikowi, to sekcja `cell` pliku zmiennych strażnika
    /// SDK aury, z którego czytają je operator, provider, strażnik i `x`: adres na
    /// [`crate::GUARD_PORT`], na którym brama wejścia szuka strażnika.
    #[test]
    fn the_cell_gives_the_guard_the_variables_of_the_sdk() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../aura-chain-sdk/testdata/cell/guard-environment.json"
        ))
        .unwrap();
        let (name, value) = guard_listen(crate::GUARD_PORT);
        let mut ours = serde_json::Map::new();
        ours.insert(
            name.into_string().unwrap(),
            value.into_string().unwrap().into(),
        );
        assert_eq!(file["cell"], serde_json::Value::Object(ours));
    }
}
