//! What the cache is asked about, and which configuration produced the answer.

use dns_proto::{Class, Name};

/// Which configuration produced a cache entry (ADR-004).
///
/// A number that increases when a new configuration commits. It sits in the
/// cache key rather than next to the value, because an entry from an older
/// generation is stale whatever its time to live (TTL) says, and the only way
/// to make that true without walking the cache is for the lookup to miss.
///
/// Nothing changes it yet. Phase 03 owns the write path that does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Generation(u64);

impl Generation {
    /// The generation a server runs under before it has read a configuration.
    pub const INITIAL: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }
}

impl Default for Generation {
    fn default() -> Self {
        Self::INITIAL
    }
}

/// What the cache is asked about: one name, in one class, under one
/// configuration.
///
/// **There is no record type here.** Every type for one name lives in one
/// value, so a name-wide denial and a per-type answer are written together
/// under one lock and cannot disagree. `03-negative-caching.md` has the
/// interleaving that forced it.
///
/// The name keeps the case it arrived in. [`Name`] compares and hashes without
/// regard to ASCII case already, so `EXAMPLE.com` and `example.COM` are one key
/// without anything being folded. Folding here would throw away the bytes the
/// 0x20 defense needs in phase 05.
///
/// The route of a stub is part of the key (`09-authoritative-zones/07-zone-types.md`). A private
/// `corp.example` behind a stub and a public one are different zones, so the answer of one is no
/// answer of the other, and a lookup under one route never reads an entry of the other.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: Name<'static>,
    pub class: Class,
    pub generation: Generation,
    /// The apex of the stub whose route answered, or `None` for every other route.
    pub stub: Option<Name<'static>>,
    /// The trust epoch of the route of the stub, which moves where its chain store is new, and 0
    /// for every other route ([`Partition::at_epoch`]).
    pub epoch: u64,
}

impl CacheKey {
    /// The key of `name` on every route but a stub's.
    pub fn new(name: Name<'static>, class: Class, generation: Generation) -> Self {
        Self {
            name,
            class,
            generation,
            stub: None,
            epoch: 0,
        }
    }

    /// The key of `name` on the route of the stub at `apex`.
    pub fn in_stub(
        name: Name<'static>,
        class: Class,
        generation: Generation,
        apex: Name<'static>,
    ) -> Self {
        Self {
            stub: Some(apex),
            ..Self::new(name, class, generation)
        }
    }

    /// The key of `name` in `partition`.
    pub fn within(name: Name<'static>, class: Class, partition: &Partition) -> Self {
        Self {
            stub: partition.stub.clone(),
            epoch: partition.epoch,
            ..Self::new(name, class, partition.generation)
        }
    }

    /// Whether this key is of `partition`: its generation, its stub and its trust epoch.
    pub fn is_in(&self, partition: &Partition) -> bool {
        self.generation == partition.generation
            && self.stub == partition.stub
            && self.epoch == partition.epoch
    }

    /// Bytes this key owns, for the memory bound.
    pub fn heap_size(&self) -> usize {
        self.name.wire_len() + self.stub.as_ref().map_or(0, Name::wire_len)
    }
}

/// The part of the cache that an entry is kept in: the configuration that produced it, and the
/// route of the stub that answered it, where a stub did. A write names it, and each key of the
/// write is made from it ([`CacheKey::within`]). A generation alone is the part of every route but
/// a stub's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Partition {
    pub generation: Generation,
    /// The apex of the stub, or `None` for every other route.
    pub stub: Option<Name<'static>>,
    /// The trust epoch of the route of the stub, and 0 for every other route.
    pub epoch: u64,
}

impl Partition {
    /// The part of the route of the stub at `apex`, under `generation`, at epoch 0.
    pub fn in_stub(generation: Generation, apex: Name<'static>) -> Self {
        Self {
            generation,
            stub: Some(apex),
            epoch: 0,
        }
    }

    /// The same part at the trust epoch `epoch`. A reload that gives a stub a new chain store
    /// moves its epoch, so what the old store proved, an answer that lands after the reload
    /// included, is never read under the new one (`09-authoritative-zones/07-zone-types.md`).
    #[must_use]
    pub fn at_epoch(self, epoch: u64) -> Self {
        Self { epoch, ..self }
    }
}

impl From<Generation> for Partition {
    fn from(generation: Generation) -> Self {
        Self {
            generation,
            stub: None,
            epoch: 0,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn key(wire: &[u8], generation: u64) -> CacheKey {
        CacheKey::new(name(wire), Class::IN, Generation::new(generation))
    }

    /// RFC 4343: the DNS is case insensitive. Two spellings of one name are one
    /// entry, in a hash map as well as under `==`.
    #[test]
    fn case_does_not_make_a_second_key() {
        let lower = key(b"\x07example\x03com\x00", 0);
        let upper = key(b"\x07EXAMPLE\x03COM\x00", 0);
        assert_eq!(lower, upper);

        let mut map = HashMap::new();
        map.insert(lower, 1);
        map.insert(upper, 2);
        assert_eq!(map.len(), 1, "one name became two entries");
    }

    /// The case that arrived is the case that is stored. Phase 05 sends a query
    /// with randomized case and checks the reply against what it sent, which is
    /// impossible if anything on the way in folds the name.
    #[test]
    fn the_name_keeps_the_case_it_arrived_in() {
        let mixed = key(b"\x07ExAmPlE\x03CoM\x00", 0);
        let first = mixed.name.labels().next().expect("the name has a label");
        assert_eq!(first, b"ExAmPlE");
    }

    /// ADR-004: an entry from an older generation is stale whatever its TTL
    /// says, and a lookup under the new generation missing is what makes that
    /// true without walking the cache.
    #[test]
    fn a_new_generation_is_a_different_key() {
        assert_ne!(
            key(b"\x07example\x03com\x00", 0),
            key(b"\x07example\x03com\x00", 1)
        );
    }

    #[test]
    fn the_class_is_part_of_the_key() {
        let internet = key(b"\x07example\x03com\x00", 0);
        let chaos = CacheKey::new(
            name(b"\x07example\x03com\x00"),
            Class::CH,
            Generation::INITIAL,
        );
        assert_ne!(internet, chaos);
    }
}
