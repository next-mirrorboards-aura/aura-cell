//! Komórka TEE Aury (AF-Q225): kontener obok kontenera najemcy w podzie maszyny poufnej, który
//! podaje raport atestacji tej maszyny przez HTTPS.
//!
//! - [`report`]: źródło raportu, czyli configfs-tsm jądra gościa (SEV-SNP i TDX) albo raport dev
//!   bez TEE (localnet);
//! - [`binding`]: klucz TLS tego uruchomienia i powiązanie raportu z nim;
//! - [`server`]: `POST /quote`, `GET /info` i `GET /healthz` przez HTTPS;
//! - [`rate`]: limit tempa raportów;
//! - [`supervisor`]: nadzorca, który trzyma gniazdo przez restarty części roboczej;
//! - [`ready`]: sonda operatora, czy port trzyma proces tego kontenera;
//! - [`lease`]: najem komórki, który wiąże `report_data`;
//! - [`link`]: ramki łącza `serve` ↔ strażnik;
//! - [`config`]: ustawienia `AURA_CELL_*` od operatora.

pub mod binding;
pub mod config;
pub mod lease;
pub mod link;
pub mod rate;
pub mod ready;
pub mod report;
pub mod server;
pub mod supervisor;

/// Port komórki w podzie; ta sama stała co `CellPort` w SDK Go, którą operator wystawia
/// i sprawdza.
pub const PORT: u16 = 8790;
