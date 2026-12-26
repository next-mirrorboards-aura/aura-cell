//! Klucze łącznika po stronie `serve` (tylko Linux, FW-182, FW-333, FW-338). Przychodzą trzecim sekretem
//! pakietu; `serve` trzyma je w pamięci i podaje kontenerowi łącznika przez gniazdo
//! ([`aura_connector::link`]), więc łącznik po restarcie dostaje te same.
//!
//! Listy połączeń i miejsc i to, czyja jest część, pochodzą z koperty tej komórki, a nie z pakietu ani od
//! strażnika. Klucze znikają po terminie, przy nowszej dostawie i gdy strażnik mówi, że wiązanie usługi
//! wskazuje inny najem ([`GuardStage::Unbound`]).

use std::convert::Infallible;
use std::sync::Arc;

use aura_chain_sdk::cell::connections::Connections;
use aura_chain_sdk::cell::places::Places;
use aura_connector::held::{Clock, Held, Keys};
use aura_connector::link::Feed;
use aura_connector::part::{Owner, Part, PartError};
use aura_guard::config::Config;
use serde::Serialize;
use tokio::net::UnixListener;

use crate::guard_link::GuardLink;
use crate::link::GuardStage;

/// Łącznik tej komórki.
#[derive(Debug)]
pub struct Connector {
    owner: Owner,
    connections: Connections,
    places: Option<Places>,
    held: Arc<Held>,
    feed: Feed,
}

/// Stan łącznika w `/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Info {
    /// Co ma `serve`: `awaiting`, `held` albo `expired`. Bez `held` komórka czeka na dostawę.
    pub state: &'static str,
    /// Czas podpisu części, którą ma sam łącznik; bez niej `null`.
    pub issued_at: Option<u64>,
    /// Koniec terminu części, którą ma `serve`; bez niej `null`.
    pub expires_at: Option<u64>,
}

impl Connector {
    /// Łącznik usługi z konfiguracji strażnika `config` z listami `connections` i `places` z tej samej
    /// koperty.
    pub fn new(
        config: &Config,
        connections: Connections,
        places: Option<Places>,
        clock: Clock,
    ) -> Self {
        let guard = &config.common.guard;
        let held = Arc::new(Held::new(clock));
        Self {
            owner: Owner {
                installation: guard.installation.clone(),
                chain_id: guard.chain_id.clone(),
                service: guard.service_identity.clone(),
                lease: config.lease.to_string(),
            },
            connections,
            places,
            feed: Feed::new(Arc::clone(&held)),
            held,
        }
    }

    /// Część z sekretu `secret` pakietu podpisanego w `issued_at`, sprawdzona z listami i z tą komórką.
    pub fn part(&self, secret: &[u8], issued_at: u64) -> Result<Part, PartError> {
        Part::new(
            secret,
            &self.connections.encode(),
            self.places.as_ref().map(Places::encode).as_deref(),
            issued_at,
            self.owner.clone(),
        )
    }

    /// Zastępuje klucze częścią `part`, którą strażnik już zobaczył w tej samej dostawie. Starszej ani po
    /// terminie nie bierze: stan w `/info` zostaje wtedy bez zmian.
    pub fn keep(&self, part: Part) {
        if let Err(why) = self.held.keep(part) {
            tracing::warn!(%why, "the keys of the connector");
        }
    }

    /// Czy łącznik jest połączony.
    pub fn connected(&self) -> bool {
        self.feed.told().borrow().connected
    }

    /// Stan do `/info`.
    pub fn info(&self) -> Info {
        let (state, expires_at) = match self.held.now() {
            Keys::Awaiting => ("awaiting", None),
            Keys::Held(part) => ("held", Some(part.keys.expires_at())),
            Keys::Expired => ("expired", None),
        };
        Info {
            state,
            issued_at: self.feed.told().borrow().issued_at,
            expires_at,
        }
    }

    /// Podaje klucze użytkownikowi `user` na `listener`, pilnuje terminu i wiązania z łącza `link`; działa do
    /// końca `serve`.
    pub async fn run(&self, listener: UnixListener, user: u32, link: &GuardLink) -> Infallible {
        // Wiązanie przed podaniem: część, która przyszła, gdy usługa nie jest związana, nie wychodzi.
        tokio::select! {
            biased;
            never = self.watch(link) => never,
            never = self.held.expire() => never,
            never = self.feed.serve(&listener, user) => never,
        }
    }

    /// Zapomina klucze, dopóki strażnik mówi [`GuardStage::Unbound`]: także te, które przyszły potem.
    async fn watch(&self, link: &GuardLink) -> Infallible {
        let mut state = link.state();
        let mut keys = self.held.keys();
        loop {
            keys.borrow_and_update();
            let unbound = state.borrow_and_update().as_ref().is_some_and(|linked| {
                linked
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.stage == GuardStage::Unbound)
            });
            if unbound {
                self.held.forget();
            }
            tokio::select! {
                changed = state.changed() => changed.expect("the link lives as long as serve"),
                changed = keys.changed() => changed.expect("the keys live as long as their owner"),
            }
        }
    }
}
