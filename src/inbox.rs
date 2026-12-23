//! Skrzynka sekretów `serve` (tylko Linux): łącze ze strażnikiem ([`crate::guard_link`]) i klucze
//! ofert ([`crate::secrets::Offers`]) razem.

use std::sync::Arc;

use thiserror::Error;

use crate::guard_link::GuardLink;
use crate::link::{GuardStage, Ready};
use crate::ready::NotReady;
use crate::secrets::{Offers, Opener, Recipient};

/// Skrzynka sekretów `serve`: adresat pakietów, łącze ze strażnikiem i klucze ofert.
#[derive(Debug)]
pub struct Inbox {
    /// Strażnik tej komórki, złożony z jej własnego środowiska: tylko jemu `serve` podaje klucze.
    pub recipient: Recipient,
    pub link: Arc<GuardLink>,
    pub offers: Offers,
}

/// Dlaczego komórka nie przyjmuje teraz sekretów.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Unavailable {
    #[error("{}", NotReady::NoGuard)]
    NoGuard,
    #[error("{}", NotReady::NoState)]
    NoState,
    #[error("{}", NotReady::OtherGuard)]
    OtherGuard,
}

impl From<Unavailable> for NotReady {
    fn from(why: Unavailable) -> NotReady {
        match why {
            Unavailable::NoGuard => NotReady::NoGuard,
            Unavailable::NoState => NotReady::NoState,
            Unavailable::OtherGuard => NotReady::OtherGuard,
        }
    }
}

impl Inbox {
    pub fn new(recipient: Recipient, link: Arc<GuardLink>, opener: Arc<dyn Opener>) -> Inbox {
        Inbox {
            recipient,
            link,
            offers: Offers::new(opener),
        }
    }

    /// Zapomina klucze ofert, gdy łącze się kończy albo przychodzi nowe; działa do końca `serve`.
    pub async fn follow(self: Arc<Self>) {
        let mut state = self.link.state();
        let mut generation = state
            .borrow_and_update()
            .as_ref()
            .map(|linked| linked.generation);
        while state.changed().await.is_ok() {
            let now = state
                .borrow_and_update()
                .as_ref()
                .map(|linked| linked.generation);
            if now != generation {
                self.offers.forget_except(now);
                generation = now;
            }
        }
    }

    /// Generacja łącza i stan strażnika, gdy strażnik jest, podał stan i jest strażnikiem tej
    /// komórki: jego najem, usługa, epoka, skrót konfiguracji i nadawca są dokładnie takie jak
    /// w środowisku `serve` (M8 przeglądu planu S4). Strażnik biegnie w osobnym kontenerze, więc
    /// samo łącze nie mówi, że oba kontenery dostały tę samą konfigurację.
    pub fn ready(&self) -> Result<(u64, Ready), Unavailable> {
        let state = self.link.state();
        let state = state.borrow();
        let linked = state.as_ref().ok_or(Unavailable::NoGuard)?;
        let ready = linked.ready.as_ref().ok_or(Unavailable::NoState)?;
        if Recipient::told(ready) != self.recipient {
            return Err(Unavailable::OtherGuard);
        }
        Ok((linked.generation, ready.clone()))
    }

    /// Czy strażnik tej komórki ma klucz stanu (H1 przeglądu planu S4) i wiązanie usługi wskazuje
    /// jego (FW-316): każdy stan po [`GuardStage::AwaitingSecrets`] poza [`GuardStage::Unbound`];
    /// inaczej powód.
    pub fn readiness(&self) -> Result<(), NotReady> {
        match self.ready() {
            Ok((_, ready)) if ready.stage == GuardStage::AwaitingSecrets => {
                Err(NotReady::NoStateKey)
            }
            Ok((_, ready)) if ready.stage == GuardStage::Unbound => Err(NotReady::Unbound),
            Ok(_) => Ok(()),
            Err(why) => Err(why.into()),
        }
    }
}
