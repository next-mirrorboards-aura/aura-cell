//! Program komórki czytany jako tekst: to, czego nie widać w jego odpowiedziach. Na każdej platformie, choć
//! sam program działa tylko na Linuksie.

/// Strażnik komórki biegnie na runtime swojej biblioteki, która ustala liczbę jego wątków.
#[test]
fn the_guard_runs_on_the_runtime_of_its_library() {
    let program = include_str!("../src/main.rs");
    let (_, guard) = program.split_once("fn guard() -> Outcome {").unwrap();
    let (guard, _) = guard.split_once("\n    }\n").unwrap();
    assert!(guard.contains("aura_guard::life::runtime()?.block_on("));
}
