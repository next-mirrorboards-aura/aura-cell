//! Wspólne dla testów komórki, kompilowane na każdej platformie.

use std::path::Path;

/// Usługa strażnika w testach.
pub const SERVICE: &str = "mania/echo";

/// Klucz nadawcy sekretów strażników testów: klucz publiczny ziarna `[9; 32]`.
pub const SENDER: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

/// Pełna konfiguracja strażnika testów z katalogiem stanu `state` i plikiem tokenu `token_file`:
/// węzły, których strażnik bez klucza stanu nie pyta, usługa [`SERVICE`] i nadawca [`SENDER`].
pub fn guard_variables(state: &Path, token_file: &Path) -> Vec<(String, String)> {
    let path = |path: &Path| path.to_str().unwrap().to_owned();
    [
        ("AURA_GUARD_AURA", "127.0.0.1:9".to_owned()),
        ("AURA_GUARD_AURA_RPC", "127.0.0.1:9".to_owned()),
        ("AURA_GUARD_CHECKPOINT_HEIGHT", "3".to_owned()),
        ("AURA_GUARD_CHECKPOINT_HASH", "01".repeat(32)),
        ("AURA_GUARD_CHAIN", "127.0.0.1:9".to_owned()),
        ("AURA_GUARD_CHAIN_ID", "mirrorboards-test".to_owned()),
        ("AURA_GUARD_INSTALLATION", "aura-test".to_owned()),
        ("AURA_GUARD_UPSTREAM", "127.0.0.1:9".to_owned()),
        ("AURA_GUARD_WORKLOAD_DIGEST", "5e".repeat(32)),
        ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo".to_owned()),
        ("AURA_GUARD_CATALOG_VERSION", "1".to_owned()),
        ("AURA_GUARD_SERVICE_IDENTITY", SERVICE.to_owned()),
        ("AURA_GUARD_STATE", path(state)),
        ("AURA_GUARD_SENDER", SENDER.to_owned()),
        ("AURA_GUARD_EPOCH", "1".to_owned()),
        ("KOREA_CALLER_GUARD_TOKEN_FILE", path(token_file)),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}
