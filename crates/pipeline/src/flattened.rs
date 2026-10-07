//! The address sets of ANAME owners (`09-authoritative-zones/03-aname.md`).
//!
//! The flattening task of the binary looks up the targets of each owner and writes the set of the
//! owner here. A query at an owner reads the map once and never waits for a lookup.
//!
//! One pointer holds the map of owners, and one pointer per owner holds its set. The task writes a
//! set after each lookup, and a target with a short lifetime is looked up every few seconds. So a
//! write to an owner that the map holds swaps the pointer of that owner alone, and copies nothing.
//! The map is copied only where an owner comes or goes.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::{ArcSwap, ArcSwapOption};
use dns_proto::{Name, Ttl};
use zone::ZoneId;

/// Which set: the zone that holds the owner, and the name of the owner. Two zones never share a
/// set. The owner of a name that a wildcard covers is the wildcard owner, as
/// `zone::Found::Flattened` names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnerKey {
    zone: ZoneId,
    owner: Name<'static>,
}

impl OwnerKey {
    pub fn new(zone: ZoneId, owner: Name<'static>) -> Self {
        Self { zone, owner }
    }
}

/// The addresses of one owner, joined from all its targets, and how long they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatSet {
    a: Vec<Ipv4Addr>,
    aaaa: Vec<Ipv6Addr>,
    /// When the set stops being fresh.
    fresh_until: Instant,
    /// When the set is dropped.
    stale_until: Instant,
}

impl FlatSet {
    /// A set of these addresses, each once and in order, so the same addresses make the same set.
    pub fn new(
        mut a: Vec<Ipv4Addr>,
        mut aaaa: Vec<Ipv6Addr>,
        fresh_until: Instant,
        stale_until: Instant,
    ) -> Self {
        a.sort_unstable();
        a.dedup();
        aaaa.sort_unstable();
        aaaa.dedup();
        Self {
            a,
            aaaa,
            fresh_until,
            stale_until,
        }
    }

    pub fn a(&self) -> &[Ipv4Addr] {
        &self.a
    }

    pub fn aaaa(&self) -> &[Ipv6Addr] {
        &self.aaaa
    }

    pub fn fresh_until(&self) -> Instant {
        self.fresh_until
    }

    pub fn stale_until(&self) -> Instant {
        self.stale_until
    }

    /// The lifetime of an answer from this set at `now`: the whole seconds left until the set
    /// stops being fresh, so no client holds it past the lifetime of its sources. `None` for a set
    /// that is not fresh at `now`.
    pub fn ttl_at(&self, now: Instant) -> Option<Ttl> {
        let left = self.fresh_until.checked_duration_since(now)?;
        if left.is_zero() {
            return None;
        }
        let seconds = u32::try_from(left.as_secs())
            .unwrap_or(u32::MAX)
            .min(Ttl::MAX);
        Ttl::new(seconds)
    }
}

/// The last good address set of each ANAME owner, written by the flattening task and read by a
/// query.
#[derive(Debug, Default)]
pub struct Flattened(ArcSwap<HashMap<OwnerKey, Arc<ArcSwapOption<FlatSet>>>>);

impl Flattened {
    /// The set of one owner, as it is now.
    pub fn get(&self, key: &OwnerKey) -> Option<Arc<FlatSet>> {
        self.0.load().get(key)?.load_full()
    }

    /// Make a slot for the set of an owner, with no set in it yet. An owner that the map holds
    /// keeps its slot and its set.
    pub fn add(&self, key: OwnerKey) {
        if self.0.load().contains_key(&key) {
            return;
        }
        self.0.rcu(|map| {
            let mut next = HashMap::clone(map);
            next.entry(key.clone()).or_default();
            next
        });
    }

    /// Write the set of an owner that the map holds, in place of the one it had, and say whether
    /// it was written. Only the slot changes. A set for an owner that the map does not hold is
    /// dropped: a lookup can end after its owner is gone, and its set must not bring it back.
    pub fn insert(&self, key: &OwnerKey, set: FlatSet) -> bool {
        match self.0.load().get(key) {
            Some(slot) => {
                slot.store(Some(Arc::new(set)));
                true
            }
            None => false,
        }
    }

    /// Drop an owner and its set, for an owner that is gone. A lookup that ends after this finds
    /// no slot, or writes into the slot that it read before, which nothing reads any more.
    pub fn remove(&self, key: &OwnerKey) {
        self.0.rcu(|map| {
            let mut next = HashMap::clone(map);
            next.remove(key);
            next
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn key(zone: &str, owner: &str) -> OwnerKey {
        OwnerKey::new(
            ZoneId::new(zone).expect("an id"),
            Name::from_text(owner).expect("a name"),
        )
    }

    /// The same addresses in another order, or twice, make the same set.
    #[test]
    fn a_set_holds_each_address_once_in_order() {
        let now = Instant::now();
        let set = FlatSet::new(
            vec![
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 2),
            ],
            vec![
                "2001:db8::2".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
            now,
            now,
        );
        assert_eq!(
            set.a(),
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(
            set.aaaa(),
            [
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8::2".parse().unwrap()
            ]
        );
    }

    /// An answer carries the whole seconds left until the set stops being fresh, and a set past
    /// that answers nothing.
    #[test]
    fn the_lifetime_of_an_answer_is_the_time_left() {
        let now = Instant::now();
        let set = FlatSet::new(
            Vec::new(),
            Vec::new(),
            now + Duration::from_millis(100_500),
            now + Duration::from_secs(86_400),
        );
        assert_eq!(set.ttl_at(now), Ttl::new(100));
        assert_eq!(set.ttl_at(now + Duration::from_secs(60)), Ttl::new(40));
        assert_eq!(
            set.ttl_at(now + Duration::from_millis(100_400)),
            Ttl::new(0)
        );
        assert_eq!(set.ttl_at(now + Duration::from_millis(100_500)), None);
        assert_eq!(set.ttl_at(now + Duration::from_secs(200)), None);
    }

    /// A set belongs to one owner of one zone, and a write or a removal touches that one alone.
    #[test]
    fn a_set_is_read_by_the_zone_and_the_owner() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let set = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        flattened.add(key("home", "home.arpa"));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert!(flattened.insert(&key("home", "home.arpa"), set.clone()));
        assert_eq!(
            flattened.get(&key("home", "HOME.arpa")).as_deref(),
            Some(&set)
        );
        assert_eq!(flattened.get(&key("other", "home.arpa")), None);
        flattened.add(key("other", "home.arpa"));
        assert!(flattened.insert(&key("other", "home.arpa"), set.clone()));
        flattened.remove(&key("home", "home.arpa"));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert_eq!(
            flattened.get(&key("other", "home.arpa")).as_deref(),
            Some(&set)
        );
    }

    /// A set for an owner that the map does not hold is dropped, so a lookup that ends after its
    /// owner is gone does not bring the owner back. A slot that a write read before the removal
    /// is a slot that nothing reads.
    #[test]
    fn a_set_for_a_removed_owner_stays_out() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let set = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        assert!(!flattened.insert(&key("home", "home.arpa"), set.clone()));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);

        flattened.add(key("home", "home.arpa"));
        let read_before = flattened.0.load_full();
        flattened.remove(&key("home", "home.arpa"));
        if let Some(slot) = read_before.get(&key("home", "home.arpa")) {
            slot.store(Some(Arc::new(set.clone())));
        }
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
        assert!(!flattened.insert(&key("home", "home.arpa"), set));
        assert_eq!(flattened.get(&key("home", "home.arpa")), None);
    }

    /// A new set for an owner that the map holds replaces the set alone, and the map stays the
    /// same map. Adding an owner that the map holds keeps its set.
    #[test]
    fn a_new_set_for_a_known_owner_copies_no_map() {
        let now = Instant::now();
        let flattened = Flattened::default();
        let first = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 1)], Vec::new(), now, now);
        let second = FlatSet::new(vec![Ipv4Addr::new(192, 0, 2, 2)], Vec::new(), now, now);
        flattened.add(key("home", "home.arpa"));
        assert!(flattened.insert(&key("home", "home.arpa"), first));
        let before = flattened.0.load_full();
        assert!(flattened.insert(&key("home", "home.arpa"), second.clone()));
        flattened.add(key("home", "home.arpa"));
        assert!(Arc::ptr_eq(&before, &flattened.0.load_full()));
        assert_eq!(
            flattened.get(&key("home", "home.arpa")).as_deref(),
            Some(&second)
        );
    }
}
