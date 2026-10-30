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
/// answer of the other, and a lookup under one route never reads an entry of the other. The route
/// of every `[[forward]]` is part of it too. A router behind a forward and the ordinary route give
/// their own answers for one name, so neither reads what the other said, a negative answer
/// included, and the trust epoch of a validating forward keeps what an old chain store proved
/// unread, and the rest of the cache stays. The first version gave a forward that does not validate
/// the shared part, so the answer of a router for a public name answered every client, and a
/// validating ordinary route served it unchecked
/// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`). Found by review.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: Name<'static>,
    pub class: Class,
    pub generation: Generation,
    /// The route whose part of the cache holds the entry.
    pub route: PartRoute,
    /// The trust epoch of the route, which moves where its chain store is new, and 0 for the
    /// shared part ([`Partition::at_epoch`]).
    pub epoch: u64,
}

/// Which route's part of the cache an entry is in (`09-authoritative-zones/07-zone-types.md`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum PartRoute {
    /// The part of the ordinary route, of the walk from the root, and of the zones of this server.
    #[default]
    Shared,
    /// The part of the stub zone at this apex.
    Stub(Name<'static>),
    /// The part of the `[[forward]]` of this suffix, validating or not.
    Forward(Name<'static>),
}

impl PartRoute {
    /// The apex of the stub of this part, where it is the part of a stub.
    pub fn stub(&self) -> Option<&Name<'static>> {
        match self {
            Self::Stub(apex) => Some(apex),
            Self::Shared | Self::Forward(_) => None,
        }
    }

    /// The suffix of the forward of this part, where it is the part of a forward.
    pub fn forward(&self) -> Option<&Name<'static>> {
        match self {
            Self::Forward(suffix) => Some(suffix),
            Self::Shared | Self::Stub(_) => None,
        }
    }

    /// The name of the route, the apex of a stub or the suffix of a forward, above which no name
    /// is of this part. `None` for the shared part.
    pub fn top(&self) -> Option<&Name<'static>> {
        match self {
            Self::Stub(name) | Self::Forward(name) => Some(name),
            Self::Shared => None,
        }
    }
}

impl CacheKey {
    /// The key of `name` in the shared part: the ordinary route, the walk from the root and the
    /// zones of this server. A key of a stub or of a `[[forward]]` comes from [`CacheKey::within`]
    /// and the [`Partition`] of the route, or from [`CacheKey::in_stub`]. Under this key a name of
    /// a forward is the ordinary route's view of it, which the forward never reads, so this is not
    /// the key of a forward that does not validate. Its first doc said every route but a stub's.
    /// Found by review.
    pub fn new(name: Name<'static>, class: Class, generation: Generation) -> Self {
        Self {
            name,
            class,
            generation,
            route: PartRoute::Shared,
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
            route: PartRoute::Stub(apex),
            ..Self::new(name, class, generation)
        }
    }

    /// The key of `name` in `partition`.
    pub fn within(name: Name<'static>, class: Class, partition: &Partition) -> Self {
        Self {
            route: partition.route.clone(),
            epoch: partition.epoch,
            ..Self::new(name, class, partition.generation)
        }
    }

    /// Whether this key is of `partition`: its generation, its route and its trust epoch.
    pub fn is_in(&self, partition: &Partition) -> bool {
        self.generation == partition.generation
            && self.route == partition.route
            && self.epoch == partition.epoch
    }

    /// Bytes this key owns, for the memory bound.
    pub fn heap_size(&self) -> usize {
        self.name.wire_len() + self.route.top().map_or(0, Name::wire_len)
    }
}

/// The part of the cache that an entry is kept in: the configuration that produced it, and the
/// route of the stub or the forward that answered it, where one did. A write names it,
/// and each key of the write is made from it ([`CacheKey::within`]). A generation alone is the
/// shared part.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Partition {
    pub generation: Generation,
    /// The route of the part.
    pub route: PartRoute,
    /// The trust epoch of the route, and 0 for the shared part.
    pub epoch: u64,
}

impl Partition {
    /// The part of the route of the stub at `apex`, under `generation`, at epoch 0.
    pub fn in_stub(generation: Generation, apex: Name<'static>) -> Self {
        Self {
            generation,
            route: PartRoute::Stub(apex),
            epoch: 0,
        }
    }

    /// The part of the forward of `suffix`, under `generation`, at epoch 0, which is the epoch of a
    /// forward that does not validate.
    pub fn in_forward(generation: Generation, suffix: Name<'static>) -> Self {
        Self {
            generation,
            route: PartRoute::Forward(suffix),
            epoch: 0,
        }
    }

    /// The same part at the trust epoch `epoch`. A reload that gives a stub or a validating forward
    /// a new chain store moves its epoch, so what the old store proved, an answer that lands after
    /// the reload included, is never read under the new one (`09-authoritative-zones/07-zone-types.md`).
    #[must_use]
    pub fn at_epoch(self, epoch: u64) -> Self {
        Self { epoch, ..self }
    }
}

impl From<Generation> for Partition {
    fn from(generation: Generation) -> Self {
        Self {
            generation,
            route: PartRoute::Shared,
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

    /// The part of a forward and the part of a stub at one name, and the shared part, are three
    /// keys, and two epochs of one forward are two keys. A key is in the part it was made in alone.
    #[test]
    fn the_route_and_its_epoch_are_part_of_the_key() {
        let name = || name(b"\x04corp\x07example\x00");
        let shared = Partition::from(Generation::INITIAL);
        let stub = Partition::in_stub(Generation::INITIAL, name());
        let forward = Partition::in_forward(Generation::INITIAL, name());
        let later = forward.clone().at_epoch(1);
        let keys: Vec<CacheKey> = [&shared, &stub, &forward, &later]
            .iter()
            .map(|part| CacheKey::within(name(), Class::IN, part))
            .collect();
        for (at, key) in keys.iter().enumerate() {
            for (other, part) in [&shared, &stub, &forward, &later].iter().enumerate() {
                assert_eq!(key.is_in(part), at == other, "{at} in {other}");
            }
        }
        let distinct: std::collections::HashSet<&CacheKey> = keys.iter().collect();
        assert_eq!(distinct.len(), 4);
        assert_eq!(keys[2].route.forward(), Some(&name()));
        assert_eq!(keys[2].route.stub(), None);
        assert_eq!(keys[1].route.top(), Some(&name()));
        assert_eq!(keys[0].heap_size() + name().wire_len(), keys[2].heap_size());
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
