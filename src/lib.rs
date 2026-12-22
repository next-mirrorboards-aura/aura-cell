//! Komórka TEE Aury (AF-Q225): kontener obok kontenera najemcy w podzie maszyny poufnej, który
//! podaje raport atestacji tej maszyny przez HTTPS.
//!
//! - [`report`]: źródło raportu, czyli configfs-tsm jądra gościa (SEV-SNP i TDX) albo raport dev
//!   bez TEE (localnet);
//! - [`binding`]: klucz TLS tego uruchomienia i powiązanie raportu z nim;
//! - [`server`]: `POST /quote`, `POST /secrets`, `GET /info` i `GET /healthz` przez HTTPS (tylko
//!   Linux);
//! - [`source`]: źródło połączenia, udziały połączeń i limit tempa na źródło;
//! - [`rate`]: limit tempa raportów;
//! - [`supervisor`]: nadzorca, który trzyma oba porty przez restarty dzieci `serve` i strażnika
//!   (tylko Linux);
//! - [`control`]: gniazdo sterujące nadzorca → dziecko z deskryptorami (tylko Linux);
//! - [`ready`]: sonda operatora, czy porty trzymają procesy tego kontenera, a dzieci żyją;
//! - [`link`]: ramki łącza `serve` ↔ strażnik;
//! - [`guard_link`]: łącze ze strażnikiem po stronie `serve` (tylko Linux);
//! - [`serve_link`]: łącze z `serve` po stronie strażnika (tylko Linux);
//! - [`inbox`]: skrzynka sekretów `serve`, łącze i klucze ofert razem (tylko Linux);
//! - [`secrets`]: klucz HPKE oferty i otwarcie pakietu w `serve`;
//! - [`token`]: katalog pliku tokenu strażnika w wolumenie tokenu, który zakłada nadzorca;
//! - [`config`]: ustawienia `AURA_CELL_*` od operatora.

pub mod binding;
pub mod config;
#[cfg(target_os = "linux")]
pub mod control;
#[cfg(target_os = "linux")]
pub mod guard_link;
#[cfg(target_os = "linux")]
pub mod inbox;
pub mod link;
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

/// Port komórki w podzie; ta sama stała co `CellPort` w SDK Go, którą operator wystawia
/// i sprawdza.
pub const PORT: u16 = 8790;

/// Port strażnika w podzie, poniżej 1024: proces najemcy bez `CAP_NET_BIND_SERVICE` nie zwiąże go
/// nawet w przerwie (M7 przeglądu planu S4). Port komórki przechodzi poniżej 1024 razem
/// z operatorem (K17 S5).
pub const GUARD_PORT: u16 = 791;
