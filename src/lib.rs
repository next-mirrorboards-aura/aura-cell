//! Komórka TEE Aury (AF-Q225): kontener obok kontenera najemcy w podzie maszyny poufnej, który
//! podaje raport atestacji tej maszyny przez HTTPS.
//!
//! - [`report`]: źródło raportu, czyli configfs-tsm jądra gościa (SEV-SNP i TDX) albo raport dev
//!   bez TEE (localnet);
//! - [`binding`]: klucz TLS tego uruchomienia i powiązanie raportu z nim;
//! - [`server`]: `POST /quote`, `POST /secrets` i `GET /info` przez HTTPS i sondy kubeleta
//!   (`GET /started`, `GET /ready`) przez HTTP na porcie sondy (tylko Linux);
//! - [`network`]: czy polityka sieci poda już działa;
//! - [`source`]: źródło połączenia, udziały połączeń i limit tempa na źródło;
//! - [`rate`]: limit tempa raportów;
//! - [`supervisor`]: nadzorca kontenera, w kontenerze komórki z portami komórki, strażnika i sondy,
//!   które trzyma przez restarty dziecka (tylko Linux);
//! - [`control`]: gniazdo sterujące nadzorca → dziecko z deskryptorami (tylko Linux);
//! - [`handover`]: przekazanie portu strażnika do jego kontenera i początek łącza (tylko Linux);
//! - [`ready`]: powody, dla których komórka nie jest gotowa;
//! - [`link`]: ramki łącza `serve` ↔ strażnik;
//! - [`guard_link`]: łącze ze strażnikiem po stronie `serve` (tylko Linux);
//! - [`serve_link`]: łącze z `serve` po stronie strażnika (tylko Linux);
//! - [`inbox`]: skrzynka sekretów `serve`, łącze i klucze ofert razem (tylko Linux);
//! - [`secrets`]: klucz HPKE oferty i otwarcie pakietu w `serve`;
//! - [`token`]: katalog pliku tokenu strażnika w wolumenie tokenu, który zakłada nadzorca;
//! - [`connector`]: klucze łącznika (crate `aura-connector`) po stronie `serve`: skąd są, komu idą
//!   i kiedy znikają (tylko Linux);
//! - [`config`]: ustawienia `AURA_CELL_*` od operatora.

pub mod binding;
pub mod config;
#[cfg(target_os = "linux")]
pub mod connector;
#[cfg(target_os = "linux")]
pub mod control;
#[cfg(target_os = "linux")]
pub mod guard_link;
#[cfg(target_os = "linux")]
pub mod handover;
#[cfg(target_os = "linux")]
pub mod inbox;
pub mod link;
pub mod network;
pub mod rate;
pub mod ready;
pub mod report;
pub mod secrets;
#[cfg(target_os = "linux")]
pub mod serve_link;
#[cfg(target_os = "linux")]
pub mod server;
pub mod source;
#[cfg(target_os = "linux")]
pub mod supervisor;
pub mod token;

/// Obraz jest zawsze budową wydania (`image/inside.sh` ustawia `AURA_CELL_IMAGE`). Z asercjami roboczymi się nie
/// kompiluje: [`config`] czytałby wtedy ustawienia testów.
const _: () = assert!(option_env!("AURA_CELL_IMAGE").is_none() || !cfg!(debug_assertions));

/// Port komórki w podzie; ta sama stała co `CellPort` w SDK Go, którą operator wystawia
/// i sprawdza.
pub const PORT: u16 = 8790;

/// Port strażnika w podzie, poniżej 1024. Numer chroni dopiero z `ip_unprivileged_port_start = 1024`
/// w podzie; do tego czasu pod może pozwalać procesom bez roota wiązać porty poniżej
/// 1024 (`0` na localnecie), a port chroni to, że nadzorca wiąże go pierwszy i trzyma przez
/// restarty dzieci.
pub const GUARD_PORT: u16 = 791;

/// Port sondy w podzie (dual-stack, jak [`PORT`]): `serve` odpowiada na nim sondom `httpGet`
/// kubeleta bez TLS (`server::answer_probes`); ta sama stała co `ProbePort` w SDK Go, której
/// kontener najemcy nie deklaruje. Chroni go to samo co [`GUARD_PORT`].
pub const PROBE_PORT: u16 = 792;

/// Użytkownik kontenera strażnika: jedyny, któremu `serve` podaje port strażnika i klucze
/// ([`handover`]); ta sama stała co `GuardUser` w SDK Go.
pub const GUARD_USER: u32 = 64792;

/// Gniazdo w wolumenie wspólnym dla kontenera komórki i kontenera strażnika, którym strażnik
/// bierze swój port ([`handover`]); katalog to `CellLinkPath` w SDK Go.
pub const CELL_SOCKET: &str = "/run/aura-cell/cell.sock";

/// Plik z serwerem nazw klastra, na którym komórka sprawdza, czy polityka sieci działa ([`network`]).
pub const RESOLVER: &str = "/etc/resolv.conf";

/// Użytkownik kontenera łącznika: jedyny, któremu `serve` podaje klucze łącznika ([`connector`]).
pub const CONNECTOR_USER: u32 = 64791;

/// Użytkownik kontenera programu, nadawany przez operatora: jedyny, od którego łącznik przyjmuje wywołania.
pub const PROGRAM_USER: u32 = 64793;

/// Gniazdo kluczy łącznika, w tym samym wolumenie co [`CELL_SOCKET`]; jest tylko w komórce z łącznikiem.
pub const KEYS_SOCKET: &str = "/run/aura-cell/keys.sock";

/// Gniazdo pytań łącznika o miejsca usług, tam, gdzie [`KEYS_SOCKET`]: zakłada je `serve`, a odpowiada na
/// nim strażnik ([`handover`]).
pub const LEDGER_SOCKET: &str = "/run/aura-cell/ledger.sock";

/// Gniazdo wywołań programu, w wolumenie, do którego pisze tylko łącznik.
pub const CONNECTOR_SOCKET: &str = "/run/aura-connector/connector.sock";
