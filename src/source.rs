//! Źródło połączenia z komórką (M6 przeglądu planu S4 i M-1, M-2 przeglądu kodu S4).
//!
//! Najemca dzieli sieć poda: łączy się z pętli zwrotnej albo z dowolnego adresu poda, który sam
//! wybiera jako źródłowy (`bind` przed `connect`), z dowolnym adresem poda jako celem. Połączenie
//! jest więc „z poda” ([`Source::Pod`]), gdy którakolwiek strona to pętla zwrotna albo adres
//! łącza lokalnego (`fe80::/10`, `169.254.0.0/16`), gdy adres nadawcy jest adresem, na który
//! przyszło, albo gdy należy do adresów poda ([`PodAddresses`], z `/proc/net` przy starcie
//! `serve`). Inne źródła liczy po adresie IPv4 ([`Source::V4`]) albo IPv6 ([`Source::V6`]): na
//! porcie komórki IPv6 po sieci /64, bo jeden host ma zwykle całą sieć /64 ([`Source::of`]); na
//! porcie sondy po pełnym adresie ([`Source::of_probe`]).
//!
//! Każde źródło ma swój udział połączeń ([`Shares`], [`MAX_CONNECTIONS_PER_SOURCE`]) i swój limit
//! tempa domeny sekretów ([`Rates`]): ani najemca, ani jeden obcy nie wyczerpie miejsc i żetonów
//! nadawcy sekretów, który przychodzi przez proxy API servera.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use crate::rate::Bucket;

/// Najwięcej połączeń naraz z jednego źródła.
pub const MAX_CONNECTIONS_PER_SOURCE: usize = 16;

/// Najwięcej źródeł z własnym limitem tempa naraz; ponad to nowe źródło dostaje odmowę, dopóki
/// kubełki bezczynnych źródeł się nie napełnią.
pub const MAX_RATED_SOURCES: usize = 4096;

/// Źródło połączenia.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// Sam pod: najemca.
    Pod,
    /// Adres IPv4 spoza poda.
    V4(Ipv4Addr),
    /// Adres IPv6 spoza poda: cały albo jego sieć /64 (reszta adresu zerami), zależnie od portu.
    V6(Ipv6Addr),
}

/// Adresy interfejsów poda.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodAddresses(HashSet<IpAddr>);

impl PodAddresses {
    /// Adresy z `proc`: IPv6 z `net/if_inet6`, IPv4 lokalne (`host LOCAL`) z `net/fib_trie`.
    /// Brak pliku to brak adresów tej rodziny (np. gość bez IPv6).
    pub fn read(proc: &Path) -> io::Result<PodAddresses> {
        let mut addresses = HashSet::new();
        if let Some(text) = optional(&proc.join("net/if_inet6"))? {
            addresses.extend(inet6(&text).map(IpAddr::V6));
        }
        if let Some(text) = optional(&proc.join("net/fib_trie"))? {
            addresses.extend(fib_trie(&text).map(IpAddr::V4));
        }
        Ok(PodAddresses(addresses))
    }

    /// Adresy podane wprost (testy).
    pub fn of(addresses: impl IntoIterator<Item = IpAddr>) -> PodAddresses {
        PodAddresses(addresses.into_iter().map(|ip| ip.to_canonical()).collect())
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(&ip)
    }
}

fn optional(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Adresy z `if_inet6`: pierwsze pole wiersza to 32 cyfry szesnastkowe.
fn inet6(text: &str) -> impl Iterator<Item = Ipv6Addr> + '_ {
    text.lines().filter_map(|line| {
        let hex = line.split_whitespace().next()?;
        (hex.len() == 32)
            .then(|| u128::from_str_radix(hex, 16).ok())
            .flatten()
            .map(Ipv6Addr::from)
    })
}

/// Adresy lokalne z `fib_trie`: wiersz `|-- <adres>`, po którym (przed następnym adresem) jest
/// wiersz `/32 host LOCAL`.
fn fib_trie(text: &str) -> impl Iterator<Item = Ipv4Addr> + '_ {
    let mut last = None;
    text.lines().filter_map(move |line| {
        let line = line.trim_start();
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.trim().parse::<Ipv4Addr>().ok();
            None
        } else if line.starts_with("/32 host LOCAL") {
            last.take()
        } else {
            None
        }
    })
}

impl Source {
    /// Źródło połączenia od `peer` na adres `local` w podzie o adresach `pod`, na porcie komórki:
    /// IPv6 po sieci /64, bo jeden host ma zwykle całą sieć /64.
    pub fn of(peer: SocketAddr, local: SocketAddr, pod: &PodAddresses) -> Source {
        Source::classify(peer, local, pod, Ipv6Grain::Network)
    }

    /// Źródło połączenia na porcie sondy: IPv6 po pełnym adresie, bo węzeł, z którego pyta
    /// kubelet, i jego pody mogą mieć wspólną sieć /64.
    pub fn of_probe(peer: SocketAddr, local: SocketAddr, pod: &PodAddresses) -> Source {
        Source::classify(peer, local, pod, Ipv6Grain::Address)
    }

    fn classify(
        peer: SocketAddr,
        local: SocketAddr,
        pod: &PodAddresses,
        grain: Ipv6Grain,
    ) -> Source {
        let peer = peer.ip().to_canonical();
        let local = local.ip().to_canonical();
        let inside = |ip: IpAddr| ip.is_loopback() || link_local(ip);
        if inside(peer) || inside(local) || peer == local || pod.contains(peer) {
            return Source::Pod;
        }
        match (peer, grain) {
            (IpAddr::V4(ip), _) => Source::V4(ip),
            (IpAddr::V6(ip), Ipv6Grain::Address) => Source::V6(ip),
            (IpAddr::V6(ip), Ipv6Grain::Network) => {
                Source::V6(Ipv6Addr::from(u128::from(ip) & !u128::from(u64::MAX)))
            }
        }
    }
}

/// Ziarnistość źródła IPv6.
#[derive(Clone, Copy)]
enum Ipv6Grain {
    /// Sieć /64.
    Network,
    /// Pełny adres.
    Address,
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// Liczniki połączeń na źródło, najwyżej `most` naraz z jednego źródła.
#[derive(Debug)]
pub struct Shares {
    most: usize,
    counts: Mutex<HashMap<Source, usize>>,
}

/// Miejsce źródła; zwalnia się z końcem połączenia.
#[derive(Debug)]
pub struct Share {
    shares: Arc<Shares>,
    source: Source,
}

impl Shares {
    /// Liczniki z najwyżej `most` połączeniami naraz z jednego źródła: [`MAX_CONNECTIONS_PER_SOURCE`]
    /// na porcie komórki, [`crate::server::MAX_PROBES_PER_SOURCE`] na porcie sondy.
    pub fn new(most: usize) -> Shares {
        Shares {
            most,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// Miejsce dla `source` albo `None`, gdy źródło ma już `most` połączeń.
    pub fn take(self: &Arc<Self>, source: Source) -> Option<Share> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(source).or_default();
        if *count >= self.most {
            return None;
        }
        *count += 1;
        Some(Share {
            shares: Arc::clone(self),
            source,
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut counts = self
            .shares
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}

/// Limit tempa na źródło: każde źródło ma swój kubełek.
#[derive(Debug)]
pub struct Rates {
    per_second: u32,
    burst: u32,
    buckets: Mutex<HashMap<Source, Bucket>>,
}

impl Rates {
    pub fn new(per_second: u32, burst: u32) -> Rates {
        Rates {
            per_second,
            burst,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Żeton dla `source`. Przy [`MAX_RATED_SOURCES`] źródłach kubełki pełne (bezczynne) znikają
    /// najpierw; gdy żaden nie jest pełny, nowe źródło żetonu nie dostaje.
    pub fn take(&self, source: Source, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if !buckets.contains_key(&source) && buckets.len() >= MAX_RATED_SOURCES {
            buckets.retain(|_, bucket| !bucket.full(now));
            if buckets.len() >= MAX_RATED_SOURCES {
                return false;
            }
        }
        buckets
            .entry(source)
            .or_insert_with(|| Bucket::new(self.per_second, self.burst, now))
            .take(now)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn at(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 4000)
    }

    /// M-1 przeglądu kodu S4: najemca wybiera adres źródłowy i cel spośród adresów poda.
    #[test]
    fn every_way_from_the_pod_is_the_pod() {
        let pod = PodAddresses::of([
            "10.0.0.5".parse().unwrap(),
            "10.0.0.6".parse().unwrap(),
            "2001:db8::5".parse().unwrap(),
            "fd00::5".parse().unwrap(),
        ]);
        for (peer, local) in [
            ("127.0.0.1", "127.0.0.1"),
            ("10.0.0.5", "127.0.0.1"),
            ("127.0.0.1", "10.0.0.5"),
            ("10.0.0.5", "10.0.0.5"),
            ("10.0.0.6", "10.0.0.5"),
            ("::1", "::1"),
            ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
            ("::ffff:10.0.0.5", "::ffff:10.0.0.6"),
            ("2001:db8::5", "::1"),
            ("fe80::1", "2001:db8::5"),
            ("2001:db8::5", "fe80::1"),
            ("fd00::5", "2001:db8::5"),
            ("169.254.1.1", "10.0.0.5"),
            // Połączenie spoza poda na pętlę zwrotną albo adres łącza poda to i tak droga z poda.
            ("10.1.0.7", "127.0.0.1"),
            ("2001:db8:9::7", "fe80::1"),
            // Adres poda, którego `serve` nie zna, na niego samego.
            ("10.0.0.9", "10.0.0.9"),
        ] {
            assert_eq!(
                Source::of(at(peer), at(local), &pod),
                Source::Pod,
                "{peer} -> {local}"
            );
        }
    }

    #[test]
    fn a_peer_is_its_address_or_its_ipv6_network() {
        let pod = PodAddresses::of(["10.0.0.5".parse().unwrap()]);
        assert_eq!(
            Source::of(at("10.1.0.7"), at("10.0.0.5"), &pod),
            Source::V4("10.1.0.7".parse().unwrap())
        );
        assert_eq!(
            Source::of(at("::ffff:10.1.0.7"), at("::ffff:10.0.0.5"), &pod),
            Source::V4("10.1.0.7".parse().unwrap())
        );
        assert_eq!(
            Source::of(at("2001:db8:1:2::7"), at("2001:db8::5"), &pod),
            Source::of(at("2001:db8:1:2:ffff::9"), at("2001:db8::5"), &pod),
        );
        assert_ne!(
            Source::of(at("2001:db8:1:2::7"), at("2001:db8::5"), &pod),
            Source::of(at("2001:db8:1:3::7"), at("2001:db8::5"), &pod),
        );
    }

    #[test]
    fn a_probe_counts_an_ipv6_peer_by_its_whole_address() {
        let pod = PodAddresses::of(["2001:db8::5".parse().unwrap()]);
        assert_eq!(
            Source::of_probe(at("2001:db8:1:2::7"), at("2001:db8::5"), &pod),
            Source::V6("2001:db8:1:2::7".parse().unwrap())
        );
        assert_ne!(
            Source::of_probe(at("2001:db8:1:2::7"), at("2001:db8::5"), &pod),
            Source::of_probe(at("2001:db8:1:2::8"), at("2001:db8::5"), &pod),
        );
        // Port komórki dalej liczy całą sieć /64 jako jedno źródło.
        assert_eq!(
            Source::of(at("2001:db8:1:2::7"), at("2001:db8::5"), &pod),
            Source::V6("2001:db8:1:2::".parse().unwrap())
        );
        // IPv4 i sam pod tak samo na obu portach.
        let v4 = PodAddresses::of(["10.0.0.5".parse().unwrap()]);
        for (peer, local) in [("10.1.0.7", "10.0.0.5"), ("127.0.0.1", "10.0.0.5")] {
            assert_eq!(
                Source::of_probe(at(peer), at(local), &v4),
                Source::of(at(peer), at(local), &v4),
                "{peer}"
            );
        }
        assert_eq!(
            Source::of_probe(at("2001:db8::5"), at("2001:db8::5"), &pod),
            Source::Pod
        );
    }

    #[test]
    fn the_addresses_of_the_pod_come_from_proc() {
        let proc = tempfile::tempdir().unwrap();
        std::fs::create_dir(proc.path().join("net")).unwrap();
        std::fs::write(
            proc.path().join("net/if_inet6"),
            "00000000000000000000000000000001 01 80 10 80       lo\n\
             20010db8000000000000000000000005 02 40 00 00     eth0\n\
             fe800000000000000000000000000001 02 40 20 80     eth0\n",
        )
        .unwrap();
        std::fs::write(
            proc.path().join("net/fib_trie"),
            "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n\
             \x20    +-- 10.0.0.0/24 2 0 2\n        |-- 10.0.0.0\n           /24 link UNICAST\n\
             \x20       |-- 10.0.0.5\n           /32 host LOCAL\n\
             \x20       |-- 10.0.0.9\n           /32 host UNICAST\n\
             Local:\n  +-- 127.0.0.0/8 2 0 2\n     |-- 127.0.0.1\n        /32 host LOCAL\n",
        )
        .unwrap();
        let pod = PodAddresses::read(proc.path()).unwrap();
        assert_eq!(
            pod,
            PodAddresses::of([
                "::1".parse().unwrap(),
                "2001:db8::5".parse().unwrap(),
                "fe80::1".parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ])
        );

        // Gość bez IPv6 nie ma `if_inet6`.
        std::fs::remove_file(proc.path().join("net/if_inet6")).unwrap();
        assert_eq!(PodAddresses::read(proc.path()).unwrap().0.len(), 2);
    }

    /// Udział na porcie komórki i mniejszy na porcie sondy (2).
    #[test]
    fn a_source_holds_at_most_its_share() {
        for most in [MAX_CONNECTIONS_PER_SOURCE, 2] {
            let shares = Arc::new(Shares::new(most));
            let one = Source::V4("10.1.0.7".parse().unwrap());
            let held: Vec<Share> = (0..most).map(|_| shares.take(one).unwrap()).collect();
            assert!(shares.take(one).is_none(), "{most}");
            assert!(shares.take(Source::Pod).is_some(), "another source");
            drop(held);
            assert!(shares.take(one).is_some(), "the share comes back");
            assert!(
                shares.counts.lock().unwrap().is_empty(),
                "an empty share is gone"
            );
        }
    }

    /// M-2 przeglądu kodu S4: jedno źródło nie wyczerpie żetonów drugiego.
    #[test]
    fn one_source_does_not_spend_the_rate_of_another() {
        let now = Instant::now();
        let rates = Rates::new(1, 2);
        let noisy = Source::V4("10.1.0.7".parse().unwrap());
        let sender = Source::V4("10.96.0.1".parse().unwrap());
        assert!(rates.take(noisy, now) && rates.take(noisy, now));
        assert!(!rates.take(noisy, now));
        assert!(rates.take(sender, now));
    }

    #[test]
    fn idle_sources_make_room_and_busy_ones_do_not() {
        let now = Instant::now();
        let rates = Rates::new(1, 1);
        let source = |n: u32| Source::V4(Ipv4Addr::from(n));
        for n in 0..MAX_RATED_SOURCES as u32 {
            assert!(rates.take(source(n), now));
        }
        assert!(!rates.take(source(u32::MAX), now), "every source is busy");
        let later = now + Duration::from_secs(1);
        assert!(
            rates.take(source(u32::MAX), later),
            "idle sources made room"
        );
        assert_eq!(rates.buckets.lock().unwrap().len(), 1);
    }
}
