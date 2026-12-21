//! Limit tempa raportów: kubełek żetonów.
//!
//! Raport SEV-SNP podpisuje PSP, a raport TDX usługa QGS hosta; obie są wspólne dla wszystkich
//! maszyn hosta. Najemca, który woła `/quote` przez `localhost` bez końca, obciążałby atestację
//! sąsiadów, więc komórka daje najwyżej [`REPORTS_PER_SECOND`] raportów na sekundę, z zapasem
//! [`REPORT_BURST`] naraz.

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Raporty na sekundę: weryfikator potrzebuje jednego na sprawdzenie, a raport idzie w ułamku
/// sekundy, więc cztery na sekundę to z zapasem tyle, ile potrzebuje uczciwy dzwoniący.
pub const REPORTS_PER_SECOND: u32 = 4;

/// Najwięcej raportów naraz po przerwie: kilku weryfikatorów, którzy przyszli razem.
pub const REPORT_BURST: u32 = 8;

/// Kubełek: `burst` żetonów, przybywa ich `per_second` na sekundę; raport bierze jeden.
#[derive(Debug)]
pub struct Bucket {
    per_second: f64,
    burst: f64,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    /// Pełny kubełek w chwili `now`.
    #[must_use]
    pub fn new(per_second: u32, burst: u32, now: Instant) -> Bucket {
        Bucket {
            per_second: f64::from(per_second),
            burst: f64::from(burst),
            state: Mutex::new(State {
                tokens: f64::from(burst),
                last: now,
            }),
        }
    }

    /// Bierze żeton w chwili `now`, jeśli jest; czas, który się cofa, nie dokłada żetonów.
    /// Czy kubełek jest pełny w chwili `now`: źródło było bezczynne dość długo.
    pub fn full(&self, now: Instant) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
        state.tokens + elapsed * self.per_second >= self.burst
    }

    pub fn take(&self, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = now.saturating_duration_since(state.last).as_secs_f64();
        state.tokens = (state.tokens + elapsed * self.per_second).min(self.burst);
        state.last = state.last.max(now);
        if state.tokens < 1.0 {
            return false;
        }

        state.tokens -= 1.0;

        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_full_bucket_gives_its_burst_and_then_its_rate() {
        let start = Instant::now();
        let bucket = Bucket::new(4, 8, start);
        for n in 0..8 {
            assert!(bucket.take(start), "report {n} of the burst");
        }
        assert!(!bucket.take(start), "a report past the burst");

        // Ćwierć sekundy to jeden żeton przy czterech na sekundę, prawie ćwierć to żaden.
        assert!(!bucket.take(start + Duration::from_millis(249)));
        assert!(bucket.take(start + Duration::from_millis(250)));
        assert!(!bucket.take(start + Duration::from_millis(250)));
    }

    #[test]
    fn a_long_pause_fills_the_bucket_to_its_burst_only() {
        let start = Instant::now();
        let bucket = Bucket::new(4, 8, start);
        assert!(bucket.take(start));

        let later = start + Duration::from_secs(3600);
        for n in 0..8 {
            assert!(bucket.take(later), "report {n} after the pause");
        }
        assert!(!bucket.take(later));
    }

    #[test]
    fn time_going_back_adds_nothing() {
        let start = Instant::now() + Duration::from_secs(10);
        let bucket = Bucket::new(4, 1, start);
        assert!(bucket.take(start));
        assert!(!bucket.take(start - Duration::from_secs(5)));
        // Cofnięty zegar nie przesuwa chwili ostatniego żetonu wstecz.
        assert!(!bucket.take(start + Duration::from_millis(249)));
        assert!(bucket.take(start + Duration::from_millis(250)));
    }
}
