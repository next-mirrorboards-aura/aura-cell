//! Skrzynka sekretów `serve` (tylko Linux): łącze ze strażnikiem ([`crate::guard_link`]) i klucze
//! ofert ([`crate::secrets::Offers`]) razem.

use std::sync::Arc;

use thiserror::Error;

use crate::guard_link::GuardLink;
use crate::link::{GuardStage, Ready};
use crate::ready::NotReady;
use crate::secrets::{Offers, Opener};
use aura_chain_sdk::cell::lease::Lease;

/// Skrzynka sekretów `serve`: łącze ze strażnikiem i klucze ofert.
#[derive(Debug)]
pub struct Inbox {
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
    #[error("{}", NotReady::OtherLease)]
    OtherLease,
}

impl From<Unavailable> for NotReady {
    fn from(why: Unavailable) -> NotReady {
        match why {
            Unavailable::NoGuard => NotReady::NoGuard,
            Unavailable::NoState => NotReady::NoState,
            Unavailable::OtherLease => NotReady::OtherLease,
        }
    }
}

impl Inbox {
    pub fn new(link: Arc<GuardLink>, opener: Arc<dyn Opener>) -> Inbox {
        Inbox {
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

    /// Generacja łącza i stan strażnika, gdy strażnik jest, podał stan i jest strażnikiem najmu
    /// `lease` tej komórki (M8 przeglądu planu S4).
    pub fn ready(&self, lease: &Lease) -> Result<(u64, Ready), Unavailable> {
        let state = self.link.state();
        let state = state.borrow();
        let linked = state.as_ref().ok_or(Unavailable::NoGuard)?;
        let ready = linked.ready.as_ref().ok_or(Unavailable::NoState)?;
        if ready.lease != *lease {
            return Err(Unavailable::OtherLease);
        }
        Ok((linked.generation, ready.clone()))
    }

    /// Czy strażnik tej komórki ma klucz stanu (H1 przeglądu planu S4) i wiązanie usługi wskazuje
    /// jego (FW-316): każdy stan po [`GuardStage::AwaitingSecrets`] poza [`GuardStage::Unbound`];
    /// inaczej powód.
    pub fn readiness(&self, lease: &Lease) -> Result<(), NotReady> {
        match self.ready(lease) {
            Ok((_, ready)) if ready.stage == GuardStage::AwaitingSecrets => {
                Err(NotReady::NoStateKey)
            }
            Ok((_, ready)) if ready.stage == GuardStage::Unbound => Err(NotReady::Unbound),
            Ok(_) => Ok(()),
            Err(why) => Err(why.into()),
        }
    }
}
