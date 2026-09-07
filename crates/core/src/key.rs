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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: Name<'static>,
    pub class: Class,
    pub generation: Generation,
}

impl CacheKey {
    pub fn new(name: Name<'static>, class: Class, generation: Generation) -> Self {
        Self {
            name,
            class,
            generation,
        }
    }

    /// Bytes this key owns, for the memory bound.
    pub fn heap_size(&self) -> usize {
        self.name.wire_len()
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
