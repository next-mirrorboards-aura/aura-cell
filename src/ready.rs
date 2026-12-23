//! Powody, dla których komórka nie jest gotowa ([`NotReady`]): ciało 503 `serve` na sondę
//! gotowości kubeleta (`GET /ready` na porcie sondy, `crate::server::answer_probes`) i na
//! `/quote` z sekretami i `/secrets`, gdy komórka nie przyjmuje sekretów. `/info` nie daje
//! powodu, tylko generację i etap strażnika.

use thiserror::Error;

/// Dlaczego komórka nie przyjmuje ruchu: ciało 503 na `GET /ready` i w domenie sekretów.
/// Zamknięty zbiór pełnych zdań, bez danych najmu i ścieżek: każdy, kto dojdzie do portu sondy
/// albo do domeny sekretów, może je przeczytać. Klaster nie widzi ich w zdarzeniu sondy (kubelet
/// nie wkłada do zdarzenia ciała odpowiedzi): powód widać w odpowiedzi 503 `/ready` pytanej
/// z węzła.
/// Pętla awarii strażnika daje [`NotReady::NoGuard`] albo [`NotReady::NoState`], a nie
/// [`NotReady::NoStateKey`], który mówi tylko strażnik żywy i czekający na nadawcę.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotReady {
    #[error("no guard")]
    NoGuard,
    #[error("the guard has not told its state")]
    NoState,
    #[error("the guard is not the guard of this cell")]
    OtherGuard,
    #[error("the guard holds no state key")]
    NoStateKey,
    #[error("the binding of the service does not point to this guard")]
    Unbound,
}

impl NotReady {
    /// Każdy powód.
    pub const ALL: [NotReady; 5] = [
        NotReady::NoGuard,
        NotReady::NoState,
        NotReady::OtherGuard,
        NotReady::NoStateKey,
        NotReady::Unbound,
    ];

    /// Powód z jego zdania; inne zdanie to `None`.
    pub fn parse(text: &str) -> Option<NotReady> {
        NotReady::ALL
            .into_iter()
            .find(|reason| reason.to_string() == text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Każdy powód czyta się z powrotem ze swojego zdania, a nic innego nie jest powodem.
    #[test]
    fn every_reason_reads_back_from_its_sentence_and_nothing_else_does() {
        for reason in NotReady::ALL {
            assert_eq!(NotReady::parse(&reason.to_string()), Some(reason));
        }
        for text in [
            "",
            "ok",
            "the guard holds no state key\n",
            "The guard holds no state key",
            "no guard: the lease",
        ] {
            assert_eq!(NotReady::parse(text), None, "{text:?}");
        }
    }
}
