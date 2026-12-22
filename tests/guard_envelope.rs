//! Koperta strażnika, którą testy komórki dają prawdziwemu strażnikowi, na każdej platformie.

mod common;

/// Pełna koperta strażnika testów ma każdą wartość w jej jedynym zapisie
/// (`cell::guard_envelope::check_values` z SDK, którym sprawdza ją strażnik przy starcie):
/// inaczej testy z prawdziwym strażnikiem sprawdzałyby odmowę zapisu, nie to, co mówią.
#[test]
fn the_envelope_of_the_guard_of_the_tests_is_in_its_one_form() {
    let variables = common::guard_variables(
        std::path::Path::new("/var/lib/aura-guard"),
        std::path::Path::new("/run/aura-guard/guard/token"),
    );
    aura_chain_sdk::cell::guard_envelope::check_values(
        variables
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )
    .unwrap();
}
