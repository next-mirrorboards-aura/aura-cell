//! Ustawienia komórki. Ustawia je operator w kontenerze, według klasy uruchomieniowej:
//!
//! - `AURA_CELL_DEV=1`: raport dev bez TEE (klasa `aura-dev-runc` localnetu);
//! - `AURA_CELL_MOUNT_CONFIGFS=1`: komórka montuje configfs, gdy go nie ma; operator daje wtedy
//!   kontenerowi `CAP_SYS_ADMIN` i tylko wtedy (zapas klasy TEE, gdy gość Kata nie podaje
//!   configfs kontenerowi).
//!
//! Każda inna wartość niż `1` jest błędem, tak samo oba ustawienia naraz.
//!
//! - `AURA_CELL_LEASE`: najem komórki (`owner/dseq/gseq/oseq/provider`), wymagany: komórka bez
//!   najmu albo ze złym się nie uruchamia;
//! - `AURA_CELL_MANIFEST_SERVICE`: usługa manifestu poda (etykieta
//!   `akash.network/manifest-service`), wymagana: strażnik porównuje ją z wiązaniem usługi (FW-316);
//! - `AURA_CELL_GUARD_MEMORY`: limit pamięci kontenera strażnika w bajtach, wymagany: strażnik liczy
//!   z niego, ile trzyma naraz;
//! - `AURA_CELL_PORT`: port komórki, domyślnie [`crate::PORT`]; czyta go tylko build bez
//!   optymalizacji (`debug_assertions`), czyli testy, które uruchamiają nadzorcę obok siebie.
//!   Mierzony obraz (`image/`, `--release`) zawsze słucha na [`crate::PORT`]: operator ani provider
//!   nie przesunie portu, który potem zająłby najemca. `0` to port od
//!   systemu: nadzorca zgłasza związany port w wierszu `holding the ports` i podaje go dzieciom;
//! - `AURA_CELL_GUARD_PORT`: port strażnika, domyślnie [`crate::GUARD_PORT`]; tak samo tylko
//!   w buildzie testów, `0` to port od systemu;
//! - `AURA_CELL_PROBE_PORT`: port sondy, domyślnie [`crate::PROBE_PORT`]; tak samo tylko
//!   w buildzie testów, `0` to port od systemu;
//! - `AURA_CELL_POD_PROBES`: `1`, gdy port sondy ma przyjmować połączenia z samego poda (testy,
//!   które pytają z pętli zwrotnej); czyta ją tylko build testów (zła wartość kończy nadzorcę na
//!   starcie), a w komórce port sondy zawsze zamyka połączenia z poda;
//!
//! - `AURA_CELL_SOCKET`: gniazdo, którym strażnik bierze od komórki swój port
//!   ([`crate::handover`]), domyślnie [`crate::CELL_SOCKET`]; tylko w buildzie testów;
//! - `AURA_CELL_GUARD_USER`: użytkownik strażnika, którego komórka przyjmuje na tym gnieździe,
//!   domyślnie [`crate::GUARD_USER`]; tylko w buildzie testów;
//! - `AURA_CELL_KEYS_SOCKET`, `AURA_CELL_CONNECTOR_USER`: gniazdo kluczy łącznika i jego użytkownik,
//!   domyślnie [`crate::KEYS_SOCKET`] i [`crate::CONNECTOR_USER`]; tylko w buildzie testów. Gniazdo pytań
//!   łącznika do strażnika ([`crate::LEDGER_SOCKET`]) leży zawsze w tym samym katalogu ([`ledger_socket`]);
//! - `AURA_CELL_CONNECTOR_SOCKET`, `AURA_CELL_PROGRAM_USER`: gniazdo wywołań programu i jego użytkownik,
//!   domyślnie [`crate::CONNECTOR_SOCKET`] i [`crate::PROGRAM_USER`]; tylko w buildzie testów;
//! - `AURA_CELL_NODE`: adres węzła poda, tylko w kontenerze komórki. Z nim i z `KUBERNETES_SERVICE_HOST`
//!   i `KUBERNETES_SERVICE_PORT` od kubeleta komórka sprawdza, czy polityka sieci poda już działa
//!   ([`crate::network`]); wszystkie trzy są wymagane;
//! - `AURA_CELL_RESOLVER`: plik z serwerem nazw, na którym komórka sprawdza politykę sieci, domyślnie
//!   [`crate::RESOLVER`]; tylko w buildzie testów.
//!
//! Kontener komórki i kontener strażnika dostają od operatora tę samą konfigurację strażnika
//! (koperty, najem i usługę manifestu), a każdy proces czyta ją tą samą funkcją
//! ([`guard_config`]): strażnik na niej działa, a `serve` bierze z niej adresata sekretów
//! i podaje klucz tylko strażnikowi, który ma taką samą ([`crate::inbox`]).
//!
//! Dziecko nadzorcy dostaje środowisko jawną listą ([`environment`]).

use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::path::PathBuf;

use aura_chain_sdk::cell::connections::{CONNECTOR_LIST, Connections, ConnectionsError};
use aura_chain_sdk::cell::guard_config::OWN_PREFIXES;
use aura_chain_sdk::cell::places::{CONNECTOR_PLACES, Places, PlacesError};
use aura_guard::config::Config;
use korea::envelope::Variables;
use thiserror::Error;

use crate::network::{self, Place, Targets};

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
    #[error("{variable} is {value:?}; it is a port from 1 to 65535 in decimal, 0 or unset")]
    Port {
        variable: &'static str,
        value: String,
    },
    #[error("{0} is set by the cell, not by its operator")]
    SetByTheCell(&'static str),
    #[error("the configuration of the guard: {0}")]
    Guard(String),
    #[error("AURA_CELL_POD_PROBES is {0:?}; it is 1 or unset")]
    PodProbes(String),
    #[error("{variable} is {value:?}; it is a number of a user or unset")]
    User {
        variable: &'static str,
        value: String,
    },
    #[error(
        "{0} names no address: the cell has nothing to check the network policy of its pod with"
    )]
    Unchecked(&'static str),
    #[error("AURA_CONNECTOR_LIST: {0}")]
    Connections(#[from] ConnectionsError),
    #[error("AURA_CONNECTOR_PLACES: {0}")]
    Places(#[from] PlacesError),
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

/// Gniazdo, którym strażnik bierze swój port.
pub fn socket(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    path_of(&lookup, "AURA_CELL_SOCKET", crate::CELL_SOCKET)
}

/// Adres API klastra, który kubelet daje każdemu kontenerowi.
const CLUSTER_API: [&str; 2] = ["KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT"];

/// Adresy, na których komórka sprawdza politykę sieci swojego poda ([`crate::network`]): `resolver` to
/// tekst pliku [`resolver`].
///
/// # Errors
///
/// [`ConfigError::Unchecked`] z nazwą ustawienia, którego brakuje albo które nie jest adresem: komórka,
/// która nie ma na czym sprawdzić polityki, nie startuje.
pub fn network(
    lookup: impl Fn(&str) -> Option<String>,
    resolver: &str,
) -> Result<Targets, ConfigError> {
    fn read<T: std::str::FromStr>(
        lookup: &impl Fn(&str) -> Option<String>,
        variable: &'static str,
    ) -> Result<T, ConfigError> {
        let value = lookup(variable).and_then(|value| value.parse().ok());
        value.ok_or(ConfigError::Unchecked(variable))
    }
    let [host, port] = CLUSTER_API;
    let name_server = network::name_server(resolver).ok_or(ConfigError::Unchecked("nameserver"))?;
    let api = SocketAddr::new(read(&lookup, host)?, read(&lookup, port)?);
    let node = read(&lookup, "AURA_CELL_NODE")?;
    Ok([
        (
            Place::NameServer,
            SocketAddr::new(name_server, network::DNS),
        ),
        (Place::ClusterApi, api),
        (Place::Kubelet, SocketAddr::new(node, network::KUBELET)),
    ])
}

/// Plik z serwerem nazw poda ([`network`]).
pub fn resolver(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    path_of(&lookup, "AURA_CELL_RESOLVER", crate::RESOLVER)
}

/// Gniazdo, z którego łącznik bierze klucze.
pub fn keys_socket(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    path_of(&lookup, "AURA_CELL_KEYS_SOCKET", crate::KEYS_SOCKET)
}

/// Gniazdo, na którym strażnik odpowiada łącznikowi: obok gniazda kluczy, bez własnego ustawienia.
pub fn ledger_socket(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    keys_socket(lookup).with_file_name("ledger.sock")
}

/// Gniazdo, na którym łącznik przyjmuje wywołania programu.
pub fn connector_socket(lookup: impl Fn(&str) -> Option<String>) -> PathBuf {
    path_of(
        &lookup,
        "AURA_CELL_CONNECTOR_SOCKET",
        crate::CONNECTOR_SOCKET,
    )
}

/// Użytkownik strażnika.
pub fn guard_user(lookup: impl Fn(&str) -> Option<String>) -> Result<u32, ConfigError> {
    user_of(&lookup, "AURA_CELL_GUARD_USER", crate::GUARD_USER)
}

/// Użytkownik łącznika.
pub fn connector_user(lookup: impl Fn(&str) -> Option<String>) -> Result<u32, ConfigError> {
    user_of(&lookup, "AURA_CELL_CONNECTOR_USER", crate::CONNECTOR_USER)
}

/// Użytkownik programu.
pub fn program_user(lookup: impl Fn(&str) -> Option<String>) -> Result<u32, ConfigError> {
    user_of(&lookup, "AURA_CELL_PROGRAM_USER", crate::PROGRAM_USER)
}

/// Ścieżka ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(not(debug_assertions))]
fn path_of(
    _lookup: &impl Fn(&str) -> Option<String>,
    _variable: &'static str,
    default: &str,
) -> PathBuf {
    default.into()
}

/// Ścieżka ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(debug_assertions)]
fn path_of(
    lookup: &impl Fn(&str) -> Option<String>,
    variable: &'static str,
    default: &str,
) -> PathBuf {
    lookup(variable)
        .unwrap_or_else(|| default.to_owned())
        .into()
}

/// Użytkownik ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(not(debug_assertions))]
fn user_of(
    _lookup: &impl Fn(&str) -> Option<String>,
    _variable: &'static str,
    default: u32,
) -> Result<u32, ConfigError> {
    Ok(default)
}

/// Użytkownik ze zmiennej `variable` w buildzie testów; w buildzie wydania zawsze `default`.
#[cfg(debug_assertions)]
fn user_of(
    lookup: &impl Fn(&str) -> Option<String>,
    variable: &'static str,
    default: u32,
) -> Result<u32, ConfigError> {
    match lookup(variable) {
        None => Ok(default),
        Some(value) => value
            .parse()
            .map_err(|_| ConfigError::User { variable, value }),
    }
}

/// Lista połączeń usługi z koperty ([`CONNECTOR_LIST`]), gdy komórka ma łącznik (FW-338). Łącznik jest
/// wtedy i tylko wtedy, gdy zmienna jest; pusta lista to błąd, a nie brak łącznika.
pub fn connections(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<Connections>, ConfigError> {
    let Some(text) = lookup(CONNECTOR_LIST) else {
        return Ok(None);
    };
    Ok(Some(Connections::decode(&text)?))
}

/// Lista miejsc z koperty ([`CONNECTOR_PLACES`]) w aurze `installation`; bez zmiennej `None`.
pub fn places(
    lookup: impl Fn(&str) -> Option<String>,
    installation: &str,
) -> Result<Option<Places>, ConfigError> {
    let Some(text) = lookup(CONNECTOR_PLACES) else {
        return Ok(None);
    };
    Ok(Some(Places::decode(&text, installation)?))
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

/// Adres, pod którym strażnik słucha w podzie: ustawia go komórka, więc wchodzi do skrótu
/// konfiguracji strażnika jako `[::]:<port strażnika>`.
pub const GUARD_LISTEN: &str = "KOREA_SERVER_LISTEN";

fn named(name: &OsStr, test: impl Fn(&str) -> bool) -> bool {
    name.to_str().is_some_and(test)
}

/// Czy zmienna `name` jest nasza ([`OWN_PREFIXES`]). Skrót konfiguracji strażnika widzi każdą taką:
/// obejmuje ją, zna z powodem spoza skrótu albo odmawia, więc komórka żadnej sama nie pomija.
fn ours(name: &str) -> bool {
    OWN_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Środowisko dziecka ze środowiska nadzorcy `variables`: każda nasza zmienna ([`OWN_PREFIXES`]) i adres
/// API klastra;
/// `ports` to porty związane przez nadzorcę, które zastępują jego własne ustawienia.
pub fn environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
    ports: &[(&str, u16)],
) -> Vec<(OsString, OsString)> {
    variables
        .into_iter()
        .filter(|(name, _)| {
            named(name, |name| {
                (ours(name) || CLUSTER_API.contains(&name))
                    && ports.iter().all(|(port, _)| name != *port)
            })
        })
        .chain(
            ports
                .iter()
                .map(|(name, port)| (name.into(), port.to_string().into())),
        )
        .collect()
}

/// Zmienne konfiguracji strażnika ze środowiska procesu `variables`: każda nasza ([`OWN_PREFIXES`]),
/// a na końcu [`GUARD_LISTEN`] na porcie `port`.
/// Operator, który sam ustawia [`GUARD_LISTEN`], to błąd: adres strażnika zna tylko komórka.
pub fn guard_variables(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
    port: u16,
) -> Result<Vec<(OsString, OsString)>, ConfigError> {
    let mut taken = Vec::new();
    for (name, value) in variables {
        if named(&name, |name| name == GUARD_LISTEN) {
            return Err(ConfigError::SetByTheCell(GUARD_LISTEN));
        }
        if named(&name, ours) {
            taken.push((name, value));
        }
    }
    taken.push((GUARD_LISTEN.into(), format!("[::]:{port}").into()));
    Ok(taken)
}

/// Konfiguracja strażnika tej komórki ze środowiska procesu `variables` ([`guard_variables`] na
/// porcie z ustawień, [`guard_port`]): ta sama w obu kontenerach.
pub fn guard_config(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
    port: u16,
) -> Result<(Config, Variables), ConfigError> {
    let variables = Variables::from_os_pairs(guard_variables(variables, port)?);
    let config = Config::read(&variables).map_err(ConfigError::Guard)?;
    Ok((config, variables))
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
        assert_eq!(socket(set), PathBuf::from(crate::CELL_SOCKET));
        assert_eq!(keys_socket(set), PathBuf::from(crate::KEYS_SOCKET));
        assert_eq!(ledger_socket(set), PathBuf::from(crate::LEDGER_SOCKET));
        assert_eq!(
            connector_socket(set),
            PathBuf::from(crate::CONNECTOR_SOCKET)
        );
        assert_eq!(resolver(set), PathBuf::from(crate::RESOLVER));
        assert_eq!(guard_user(set), Ok(crate::GUARD_USER));
        assert_eq!(connector_user(set), Ok(crate::CONNECTOR_USER));
        assert_eq!(program_user(set), Ok(crate::PROGRAM_USER));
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

    /// Dziecko dostaje tylko zmienne komórki i koperty strażnika, z portami nadzorcy zamiast jego
    /// ustawień, a strażnik w obu kontenerach czyta tylko swoje zmienne i adres od komórki.
    #[test]
    fn a_child_gets_only_the_variables_of_the_cell() {
        use std::os::unix::ffi::OsStringExt as _;

        let mut supervisor = pairs(&[
            ("AURA_CELL_DEV", "1"),
            ("AURA_CELL_LEASE", "lease"),
            ("AURA_CELL_MANIFEST_SERVICE", "echo"),
            ("AURA_CELL_GUARD_MEMORY", "67108864"),
            ("AURA_CELL_PORT", "0"),
            ("AURA_CELL_PROBE_PORT", "0"),
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("KOREA_SERVER_LOG", "info"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/token"),
            ("AURA_CONNECTOR_LIST", "[]"),
            ("KOREA_OTHER", "x"),
            ("PATH", "/bin"),
            ("HOME", "/root"),
        ]);
        supervisor.push((
            OsString::from_vec(vec![0xff, b'A']),
            OsString::from("not UTF-8"),
        ));
        let guard = [
            ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
            ("KOREA_SERVER_LOG", "info"),
            ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/token"),
            ("AURA_CONNECTOR_LIST", "[]"),
            ("KOREA_OTHER", "x"),
        ];

        assert_eq!(
            environment(
                supervisor.clone(),
                &[("AURA_CELL_PORT", 8790), ("AURA_CELL_PROBE_PORT", 792)]
            ),
            pairs(
                &[
                    &[
                        ("AURA_CELL_DEV", "1"),
                        ("AURA_CELL_LEASE", "lease"),
                        ("AURA_CELL_MANIFEST_SERVICE", "echo"),
                        ("AURA_CELL_GUARD_MEMORY", "67108864"),
                    ][..],
                    &guard,
                    &[("AURA_CELL_PORT", "8790"), ("AURA_CELL_PROBE_PORT", "792")],
                ]
                .concat()
            )
        );
        assert_eq!(
            guard_variables(supervisor.clone(), 791).unwrap(),
            pairs(
                &[
                    &[
                        ("AURA_CELL_DEV", "1"),
                        ("AURA_CELL_LEASE", "lease"),
                        ("AURA_CELL_MANIFEST_SERVICE", "echo"),
                        ("AURA_CELL_GUARD_MEMORY", "67108864"),
                        ("AURA_CELL_PORT", "0"),
                        ("AURA_CELL_PROBE_PORT", "0"),
                    ][..],
                    &guard,
                    &[("KOREA_SERVER_LISTEN", "[::]:791")],
                ]
                .concat()
            )
        );

        // Adres od operatora dziecko dostaje jak każdą kopertę i odmawia z niego startu.
        supervisor.extend(pairs(&[("KOREA_SERVER_LISTEN", "[::]:791")]));
        assert!(
            environment(supervisor.clone(), &[])
                .contains(&("KOREA_SERVER_LISTEN".into(), "[::]:791".into()))
        );
        assert_eq!(
            guard_variables(supervisor, 791),
            Err(ConfigError::SetByTheCell("KOREA_SERVER_LISTEN"))
        );
    }

    /// Komórka bierze trzy adresy do sprawdzenia polityki, a bez któregokolwiek nie startuje.
    #[test]
    fn the_network_is_checked_at_three_addresses() {
        let set = [
            ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
            ("KUBERNETES_SERVICE_PORT", "443"),
            ("AURA_CELL_NODE", "fd00::2"),
        ];
        let but = |without: &str, name: &str| {
            let found = set.iter().find(|(n, _)| *n == name && *n != without);
            found.map(|(_, value)| (*value).to_owned())
        };
        let resolver = "nameserver 10.96.0.10\n";
        assert_eq!(
            network(|name| but("", name), resolver),
            Ok([
                (Place::NameServer, "10.96.0.10:53".parse().unwrap()),
                (Place::ClusterApi, "10.96.0.1:443".parse().unwrap()),
                (Place::Kubelet, "[fd00::2]:10250".parse().unwrap()),
            ])
        );
        for (without, _) in set {
            assert_eq!(
                network(|name| but(without, name), resolver),
                Err(ConfigError::Unchecked(without))
            );
            let empty = |name: &str| {
                (name == without)
                    .then(String::new)
                    .or_else(|| but("", name))
            };
            assert_eq!(
                network(empty, resolver),
                Err(ConfigError::Unchecked(without))
            );
        }
        assert_eq!(
            network(|name| but("", name), "search a\n"),
            Err(ConfigError::Unchecked("nameserver"))
        );
        // Dziecko dostaje adres API klastra od nadzorcy, choć zmienna nie jest nasza.
        let api = pairs(&[
            ("KUBERNETES_SERVICE_HOST", "h"),
            ("KUBERNETES_SERVICE_PORT", "1"),
        ]);
        let more = pairs(&[("KUBERNETES_PORT", "tcp://h:1")]);
        assert_eq!(environment([api.clone(), more].concat(), &[]), api);
    }

    /// W buildzie testów gniazda i użytkownicy przychodzą ze zmiennych, każdy ze swojej.
    #[cfg(debug_assertions)]
    #[test]
    fn the_sockets_and_the_users() {
        type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;
        type Socket = fn(Lookup) -> PathBuf;
        let sockets: [(&str, Socket, &str); 3] = [
            ("AURA_CELL_SOCKET", |l| socket(l), crate::CELL_SOCKET),
            (
                "AURA_CELL_KEYS_SOCKET",
                |l| keys_socket(l),
                crate::KEYS_SOCKET,
            ),
            (
                "AURA_CELL_CONNECTOR_SOCKET",
                |l| connector_socket(l),
                crate::CONNECTOR_SOCKET,
            ),
        ];
        for (variable, read, default) in sockets {
            assert_eq!(read(&|_| None), PathBuf::from(default));
            let set = |name: &str| (name == variable).then(|| "/tmp/s".to_owned());
            assert_eq!(read(&set), PathBuf::from("/tmp/s"));
        }
        // Gniazdo pytań nie ma swojej zmiennej: idzie za gniazdem kluczy.
        assert_eq!(ledger_socket(|_| None), PathBuf::from(crate::LEDGER_SOCKET));
        let keys =
            |name: &str| (name == "AURA_CELL_KEYS_SOCKET").then(|| "/a/keys.sock".to_owned());
        assert_eq!(ledger_socket(keys), PathBuf::from("/a/ledger.sock"));

        type User = fn(Lookup) -> Result<u32, ConfigError>;
        let users: [(&'static str, User, u32); 3] = [
            ("AURA_CELL_GUARD_USER", |l| guard_user(l), crate::GUARD_USER),
            (
                "AURA_CELL_CONNECTOR_USER",
                |l| connector_user(l),
                crate::CONNECTOR_USER,
            ),
            (
                "AURA_CELL_PROGRAM_USER",
                |l| program_user(l),
                crate::PROGRAM_USER,
            ),
        ];
        for (variable, read, default) in users {
            let user =
                |value: &str| read(&|name: &str| (name == variable).then(|| value.to_owned()));
            assert_eq!(read(&|_| None), Ok(default));
            assert_eq!(user("0"), Ok(0));
            for bad in ["", "-1", "root", "4294967296"] {
                let value = bad.to_owned();
                assert_eq!(user(bad), Err(ConfigError::User { variable, value }));
            }
        }
    }

    /// Łącznik jest tylko z niepustą, dobrą listą; pusta lista to błąd, a nie komórka bez łącznika.
    #[test]
    fn a_connector_comes_with_its_list() {
        let read = |list: Option<&str>| {
            let list = list.map(str::to_owned);
            connections(move |name| (name == "AURA_CONNECTOR_LIST").then(|| list.clone())?)
        };
        assert!(read(None).unwrap().is_none());
        let list = r#"[{"methods":["/a.v1.A/B"],"name":"files","resource":9,"service":7,"target":"mania/xs3"}]"#;
        assert_eq!(read(Some(list)).unwrap().unwrap().encode(), list);
        for bad in ["[]", "", " "] {
            assert!(
                matches!(read(Some(bad)), Err(ConfigError::Connections(_))),
                "{bad:?}"
            );
        }
    }

    /// Lista miejsc jest tylko dobra, w aurze tej komórki; pusta to błąd, a nie brak listy.
    #[test]
    fn the_places_are_those_of_the_aura_of_the_cell() {
        let read = |list: Option<&str>, installation: &str| {
            let list = list.map(str::to_owned);
            places(
                move |name| (name == "AURA_CONNECTOR_PLACES").then(|| list.clone())?,
                installation,
            )
        };
        assert!(read(None, "aura-localnet").unwrap().is_none());
        let list = "schowek=10.0.0.7:7001";
        let got = read(Some(list), "aura-localnet").unwrap().unwrap();
        assert_eq!(got.encode(), list);
        for (bad, installation) in [("", "aura-localnet"), (list, "aura-test")] {
            assert!(
                matches!(read(Some(bad), installation), Err(ConfigError::Places(_))),
                "{bad:?} in {installation}"
            );
        }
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
        let (name, value) = guard_variables([], crate::GUARD_PORT).unwrap().remove(0);
        let mut ours = serde_json::Map::new();
        ours.insert(
            name.into_string().unwrap(),
            value.into_string().unwrap().into(),
        );
        assert_eq!(file["cell"], serde_json::Value::Object(ours));
    }

    /// Zmienne `AURA_CELL_*`, które nazywa kod komórki, i te z jej koperty u strażnika to dokładnie zmienne
    /// `AURA_CELL_*` z listy SDK spoza skrótu. Przy nazwie bez wiersza na liście strażnik odmawia całej
    /// konfiguracji, więc nie wstałby żaden z procesów komórki, który ją czyta.
    #[test]
    fn the_variables_of_the_cell_are_those_of_the_list_of_the_sdk() {
        use std::collections::BTreeSet;

        use aura_chain_sdk::cell::guard_config::GuardOf;
        use aura_guard::config::CellEnvelope;
        use korea::envelope::Envelope as _;

        let mut ours: BTreeSet<String> = CellEnvelope::FIELDS
            .iter()
            .map(|field| field.variable(CellEnvelope::KIND))
            .collect();
        for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
            let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
            let code = text.split("\n#[cfg(test)]\n").next().unwrap();
            // Nazwa to cały napis w cudzysłowie. Zmienną budowy (`option_env!`) czyta kompilator, nie proces.
            let mut before = "";
            for piece in code.split('"') {
                let name = piece.strip_prefix("AURA_CELL_").is_some_and(|rest| {
                    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                });
                if name && !before.ends_with("option_env!(") {
                    ours.insert(piece.to_owned());
                }
                before = piece;
            }
        }
        let listed: BTreeSet<String> = GuardOf::Cell
            .outside()
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .filter(|name| name.starts_with("AURA_CELL_"))
            .collect();
        assert_eq!(ours, listed);
    }

    /// Porty, użytkownik strażnika, gniazdo i ścieżki sond są te same co w pliku dwóch kontenerów
    /// komórki w SDK aury, z którego bierze je operator; obie komendy to komendy tej binarki.
    #[test]
    fn the_containers_of_the_cell_are_those_of_the_sdk() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../aura-chain-sdk/testdata/cell/containers.json"
        ))
        .unwrap();
        for (name, ours) in [
            ("cell_port", u64::from(crate::PORT)),
            ("guard_port", u64::from(crate::GUARD_PORT)),
            ("probe_port", u64::from(crate::PROBE_PORT)),
            ("guard_user", u64::from(crate::GUARD_USER)),
            ("connector_user", u64::from(crate::CONNECTOR_USER)),
            ("program_user", u64::from(crate::PROGRAM_USER)),
        ] {
            assert_eq!(file[name].as_u64(), Some(ours), "{name}");
        }
        assert_eq!(
            std::path::Path::new(crate::CELL_SOCKET).parent(),
            file["link_path"].as_str().map(std::path::Path::new)
        );
        assert_eq!(file["connector_keys_socket"], crate::KEYS_SOCKET);
        assert_eq!(
            std::path::Path::new(crate::LEDGER_SOCKET).parent(),
            std::path::Path::new(crate::KEYS_SOCKET).parent()
        );
        assert_eq!(file["connector_socket"], crate::CONNECTOR_SOCKET);
        assert_eq!(
            file["connector"]["command"],
            serde_json::json!(["/usr/local/bin/aura-cell", "connector"])
        );
        assert_eq!(
            file["cell"]["command"],
            serde_json::json!(["/usr/local/bin/aura-cell"])
        );
        assert_eq!(
            file["guard"]["command"],
            serde_json::json!(["/usr/local/bin/aura-cell", "guard"])
        );
        #[cfg(target_os = "linux")]
        for (name, ours) in [
            ("started", crate::server::STARTED_PATH),
            ("guarded", crate::server::GUARDED_PATH),
            ("connected", crate::server::CONNECTED_PATH),
            ("ready", crate::server::READY_PATH),
        ] {
            assert_eq!(file[name].as_str(), Some(ours), "{name}");
        }
    }
}
