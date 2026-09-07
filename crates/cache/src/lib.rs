//! The level 1 cache: answers held in memory so one question is not asked
//! upstream twice.
//!
//! Concrete and synchronous (ADR-003). A memory lookup takes a few hundred
//! nanoseconds and cannot fail, be cancelled, or time out. A trait that also
//! had to describe a network call would give every caller the failure modes of
//! the slowest implementation, on the path where the fast one is the point.
//!
//! Every method takes the current time as an argument. That removes a hidden
//! dependency on the clock and makes a 24 hour maximum time to live (TTL)
//! testable in microseconds.
//!
//! See `docs/02-forwarder-and-cache/02-l1-cache.md`.

mod shard;
pub mod telemetry;

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use ariadne_core::{CacheKey, Generation, RecordSet, Validation, Value};
use dns_proto::{RecordType, Ttl};
use metrics::counter;

use shard::Shard;

/// The bounds an operator puts on a TTL, and what happens to one outside them.
///
/// Neither bound comes from an RFC. Both are operational practice, and the
/// minimum is a deviation worth naming: holding an answer longer than its owner
/// asked for is the resolver overruling the zone. So the default is zero, which
/// is no deviation at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlLimits {
    /// The shortest TTL an entry is stored with. Zero means the zone decides.
    pub minimum: Ttl,
    /// The longest. It bounds how stale an entry can be after the zone changes
    /// its mind, and after a configuration change.
    pub maximum: Ttl,
}

impl TtlLimits {
    /// Seconds in a day, the default maximum.
    const DAY: u32 = 86_400;

    /// Apply both bounds to a TTL as it arrived.
    fn clamp(&self, ttl: Ttl) -> Ttl {
        ttl.max(self.minimum).min(self.maximum)
    }
}

impl Default for TtlLimits {
    fn default() -> Self {
        Self {
            // No floor. An operator who wants one sets it, and then knows they
            // asked for it.
            minimum: Ttl::ZERO,
            maximum: Ttl::new(Self::DAY).unwrap_or(Ttl::ZERO),
        }
    }
}

/// One value with the moment it stops being usable.
#[derive(Debug, Clone)]
pub struct Cached {
    pub value: Value,
    /// Computed once, on insert. Comparing an instant on every read is cheaper
    /// than subtracting one.
    pub expires_at: Instant,
    /// What was stored, after the clamp. A served TTL is never more than this,
    /// however the caller's clock compares with the one that inserted.
    pub ttl: Ttl,
    pub validation: Validation,
}

impl Cached {
    fn is_live(&self, now: Instant) -> bool {
        now < self.expires_at
    }

    /// What is left, rounded down to whole seconds.
    ///
    /// This is the number a client is told, not the number that arrived
    /// (RFC 2181 section 8). A record cached with 300 and served 100 seconds
    /// later goes out with 200, so every cache downstream expires in step with
    /// this one.
    fn remaining(&self, now: Instant) -> Ttl {
        let left = self.expires_at.saturating_duration_since(now).as_secs();
        let left = Ttl::new(u32::try_from(left).unwrap_or(u32::MAX)).unwrap_or(Ttl::ZERO);
        // Capped at what was stored. A reader that took its timestamp before
        // the writer took theirs would otherwise be told a TTL longer than the
        // one that arrived, and it is the reader's clock that decides, so this
        // is reachable whenever two threads race rather than only in a test.
        left.min(self.ttl)
    }

    fn heap_size(&self) -> usize {
        self.value.heap_size()
    }
}

/// Everything cached about one name.
///
/// One value per name rather than one per name and type, so a name-wide denial
/// and a per-type answer are written together under one lock and cannot
/// disagree. `03-negative-caching.md` adds the denial that needs it; this phase
/// stores only the per-type entries, under the same shape so that adding it is
/// not a migration.
///
/// The map is private. A caller that could reach in could store a set of one
/// type under the key of another, and then a lookup for A would answer with
/// MX records.
#[derive(Debug, Default)]
pub struct NameEntry {
    types: HashMap<RecordType, Cached>,
}

impl NameEntry {
    /// Store a set under its own type, replacing whatever was there.
    ///
    /// The type comes from the set rather than from an argument, so the two
    /// cannot disagree.
    ///
    /// A CNAME excludes every other type at the same name (RFC 1034
    /// section 3.6.2, restated in RFC 2181 section 10.1), so storing one clears
    /// the rest and storing anything else clears the CNAME. Without that, a
    /// name that changed from an address to an alias would keep answering with
    /// the old address until the old entry expired. DNSSEC lets signatures and
    /// denial records sit beside a CNAME; nothing stores those until phase 07,
    /// and this rule is where the exception will go.
    fn insert(&mut self, set: RecordSet, ttl: Ttl, expires_at: Instant) {
        let rtype = set.rtype();
        if rtype == RecordType::CNAME {
            self.types.clear();
        } else {
            self.types.remove(&RecordType::CNAME);
        }

        self.types.insert(
            rtype,
            Cached {
                value: Value::Positive(set),
                expires_at,
                ttl,
                validation: Validation::default(),
            },
        );
    }

    fn get(&self, rtype: RecordType, now: Instant) -> Option<&Cached> {
        self.types.get(&rtype).filter(|entry| entry.is_live(now))
    }

    /// Drop what has expired. Called on insert, which is the lazy sweep: an
    /// entry past its TTL is absent to a lookup and gone on the next write.
    fn expire(&mut self, now: Instant) {
        self.types.retain(|_, entry| entry.is_live(now));
    }

    fn heap_size(&self) -> usize {
        self.types.capacity() * (size_of::<RecordType>() + size_of::<Cached>())
            + self.types.values().map(Cached::heap_size).sum::<usize>()
    }
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub set: RecordSet,
    /// What is left, which is what the client must be told.
    pub ttl: Ttl,
    pub validation: Validation,
}

/// The cache.
///
/// Cheap to share: the shards are behind their own locks, so two threads
/// reading different names never meet.
#[derive(Debug)]
pub struct Cache {
    shards: Vec<RwLock<Shard>>,
    limits: TtlLimits,
    /// Seeded once, per cache, and randomly. An unseeded hash is the same on
    /// every machine, so somebody who wanted to could compute a list of names
    /// that all land on one shard and turn a sharded cache back into a single
    /// lock. The maps inside the shards randomize their own hashing; this is
    /// the choice of shard, which they do not cover.
    hasher: RandomState,
}

impl Cache {
    /// The shard count when the machine cannot say how many cores it has.
    const FALLBACK_SHARDS: usize = 8;

    /// Build a cache sized for this machine.
    ///
    /// The shard count is not configuration. One lock over everything
    /// serializes every lookup on a machine with ten cores, and the right
    /// number of shards is a property of the machine rather than a preference,
    /// so a wrong value is worse than no choice.
    pub fn new(limits: TtlLimits) -> Self {
        let cores = std::thread::available_parallelism()
            .map_or(Self::FALLBACK_SHARDS, std::num::NonZeroUsize::get);
        Self::with_shards(cores.next_power_of_two(), limits)
    }

    /// The same, with the shard count named.
    ///
    /// Private, and it stays private. Tests inside this crate need a fixed
    /// number to reason about, and an operator does not.
    fn with_shards(shards: usize, limits: TtlLimits) -> Self {
        // Rounded up here rather than trusted from the caller. The index is a
        // mask, so a count of three would leave one shard unreachable and the
        // cache would still look like it worked.
        let shards = shards.max(1).next_power_of_two();
        Self {
            shards: (0..shards).map(|_| RwLock::new(Shard::new())).collect(),
            limits,
            hasher: RandomState::new(),
        }
    }

    /// Store a set of records.
    ///
    /// `now` is when the answer **arrived**, because that is when its TTL
    /// starts counting down (RFC 1035 section 3.2.1). A set that arrived with a
    /// TTL of zero is not stored at all: RFC 2181 section 8 makes that "use
    /// this for the transaction in hand and do not remember it".
    pub fn insert(&self, generation: Generation, set: RecordSet, now: Instant) {
        // Before the clamp, not after. A TTL of zero is an instruction rather
        // than a small number: use this answer for the transaction in hand and
        // do not remember it (RFC 2181 section 8). Clamping first would let a
        // minimum turn that instruction into thirty seconds of storage.
        if set.ttl() == Ttl::ZERO {
            return;
        }
        let ttl = self.limits.clamp(set.ttl());
        let expires_at = now + Duration::from_secs(u64::from(ttl.seconds()));

        // The key is built from the set rather than passed in. A caller with
        // both in hand can hand over a key for one name and records for
        // another, and the lookup would then answer a question nobody asked.
        // A set is stored at the name its records are at, which is also what
        // makes an alias chain work: the target's records live under the
        // target's name.
        let key = CacheKey::new(set.name().clone(), set.class(), generation);

        // A lock that is poisoned means another thread panicked while holding
        // it. The cache is a copy of somebody else's data, so the answer is to
        // carry on with what is there rather than to spread the panic.
        let mut shard = match self.shard_for(&key).write() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.insert(key, set, ttl, expires_at, now);
    }

    /// Look for the records of one type at one name.
    pub fn get(&self, key: &CacheKey, rtype: RecordType, now: Instant) -> Option<Hit> {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let hit = shard.get(key, rtype, now).map(|entry| {
            let Value::Positive(set) = &entry.value;
            Hit {
                set: set.clone(),
                ttl: entry.remaining(now),
                validation: entry.validation,
            }
        });

        match &hit {
            Some(_) => counter!(telemetry::HITS).increment(1),
            None => counter!(telemetry::MISSES).increment(1),
        }
        hit
    }

    /// How many names are held. For tests and for the metric.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| match shard.read() {
                Ok(shard) => shard.len(),
                Err(poisoned) => poisoned.into_inner().len(),
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the entries account for. An estimate that undercounts, and the
    /// number the bound in the next slice acts on.
    pub fn accounted_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| match shard.read() {
                Ok(shard) => shard.accounted_bytes(),
                Err(poisoned) => poisoned.into_inner().accounted_bytes(),
            })
            .sum()
    }

    /// The shard a key belongs to.
    ///
    /// Chosen by the **name** rather than the whole key, because every type for
    /// one name has to be written together. The class and the generation are
    /// part of the key inside the shard, not part of where it lives.
    fn shard_for(&self, key: &CacheKey) -> &RwLock<Shard> {
        let index = self.shard_index(key);
        &self.shards[index]
    }

    fn shard_index(&self, key: &CacheKey) -> usize {
        let hash = self.hasher.hash_one(&key.name);
        // The count is a power of two, so the mask is the modulo.
        (hash as usize) & (self.shards.len() - 1)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ariadne_core::Generation;
    use dns_proto::{Class, Name, RData, Record};
    use std::net::Ipv4Addr;

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn key(wire: &[u8]) -> CacheKey {
        CacheKey::new(name(wire), Class::IN, Generation::INITIAL)
    }

    fn addresses(wire: &[u8], ttl: u32, count: u8) -> RecordSet {
        let records = (1..=count)
            .map(|last| {
                Record::new(
                    name(wire),
                    Class::IN,
                    Ttl::new(ttl).unwrap(),
                    RData::A(Ipv4Addr::new(192, 0, 2, last)),
                )
            })
            .collect();
        RecordSet::new(records).expect("a set of addresses")
    }

    fn alias(wire: &[u8], ttl: u32) -> RecordSet {
        RecordSet::new(vec![Record::new(
            name(wire),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::Cname(name(b"\x05other\x03com\x00")),
        )])
        .expect("an alias")
    }

    /// A mail record, used where a test needs a second type that is not an
    /// alias. Its payload is a name, so it also has a heap size worth seeing.
    fn mail(wire: &[u8], ttl: u32) -> RecordSet {
        RecordSet::new(vec![Record::new(
            name(wire),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::Mx {
                preference: 10,
                exchange: name(b"\x04mail\x05other\x03com\x00"),
            },
        )])
        .expect("a mail record")
    }

    /// One shard, so every test reasons about one lock rather than about which
    /// name landed where.
    fn cache() -> Cache {
        Cache::with_shards(1, TtlLimits::default())
    }

    const EXAMPLE: &[u8] = b"\x07example\x03com\x00";

    #[test]
    fn a_stored_set_comes_back_whole() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 3), now);

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.set.count(), 3, "a set must not be split");
        assert_eq!(hit.ttl.seconds(), 300);
    }

    #[test]
    fn a_name_that_was_never_stored_misses() {
        let cache = cache();
        assert!(
            cache
                .get(&key(EXAMPLE), RecordType::A, Instant::now())
                .is_none()
        );
    }

    /// The type is part of the lookup even though it is not part of the key.
    #[test]
    fn another_type_at_the_same_name_misses() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);

        assert!(cache.get(&key(EXAMPLE), RecordType::AAAA, now).is_none());
    }

    /// The rule that keeps every cache downstream in step with this one: a
    /// served answer carries what is left, not what arrived.
    #[test]
    fn the_served_ttl_counts_down() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), stored);

        let later = stored + Duration::from_secs(100);
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("live");
        assert_eq!(hit.ttl.seconds(), 200);
    }

    /// Part of a second is not a second. Rounding up would serve an answer one
    /// second past what its owner allowed, on every hop of every chain.
    #[test]
    fn a_part_second_rounds_down() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), stored);

        let later = stored + Duration::from_millis(100_900);
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("live");
        assert_eq!(hit.ttl.seconds(), 199);
    }

    /// An entry with a one second TTL lives for a second. Expiry is
    /// `now >= expires_at`, which is why the last moment of the second is still
    /// a hit and carries a TTL of zero.
    #[test]
    fn an_entry_lives_for_its_whole_ttl() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 1, 1), stored);

        let almost = stored + Duration::from_millis(999);
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, almost)
            .expect("live");
        assert_eq!(hit.ttl.seconds(), 0, "less than a second is left");

        let expired = stored + Duration::from_secs(1);
        assert!(cache.get(&key(EXAMPLE), RecordType::A, expired).is_none());
    }

    /// RFC 2181 section 8: a TTL of zero means use this answer now and do not
    /// remember it.
    #[test]
    fn a_zero_ttl_is_not_stored() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 0, 1), now);

        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_none());
        assert!(cache.is_empty(), "a zero TTL left something behind");
    }

    /// The maximum stops a zone that publishes a week from pinning an answer
    /// that has since changed.
    #[test]
    fn the_maximum_clamps_a_long_ttl() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 7 * 86_400, 1), now);

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.ttl.seconds(), TtlLimits::DAY, "the default maximum");
    }

    /// The minimum defaults to zero, so a zone that says one second gets one
    /// second. An operator who wants the floor asks for it and knows they are
    /// overruling the zone.
    #[test]
    fn the_minimum_is_off_by_default_and_works_when_set() {
        let now = Instant::now();

        let untouched = cache();
        untouched.insert(Generation::INITIAL, addresses(EXAMPLE, 1, 1), now);
        let hit = untouched
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("a hit");
        assert_eq!(hit.ttl.seconds(), 1, "the zone was overruled by default");

        let floored = Cache::with_shards(
            1,
            TtlLimits {
                minimum: Ttl::new(30).unwrap(),
                ..TtlLimits::default()
            },
        );
        floored.insert(Generation::INITIAL, addresses(EXAMPLE, 1, 1), now);
        let hit = floored
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("a hit");
        assert_eq!(hit.ttl.seconds(), 30);
    }

    /// A floor does not resurrect an answer the zone said not to keep. Zero is
    /// an instruction, not a small number.
    #[test]
    fn the_minimum_does_not_store_a_zero_ttl_answer() {
        let floored = Cache::with_shards(
            1,
            TtlLimits {
                minimum: Ttl::new(30).unwrap(),
                ..TtlLimits::default()
            },
        );
        let now = Instant::now();
        floored.insert(Generation::INITIAL, addresses(EXAMPLE, 0, 1), now);

        assert!(
            floored.is_empty(),
            "a zero TTL was stored because of a floor"
        );
    }

    #[test]
    fn a_second_insert_replaces_the_first() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 3), now);
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.set.count(), 1, "the old set survived the new one");
        assert_eq!(cache.len(), 1);
    }

    /// Two types at one name are one entry, written under one lock. This is the
    /// shape `03-negative-caching.md` needs, so a denial and an answer cannot
    /// disagree.
    #[test]
    fn two_types_at_one_name_are_one_entry() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);
        cache.insert(Generation::INITIAL, mail(EXAMPLE, 300), now);

        assert_eq!(cache.len(), 1, "one name became two entries");
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_some());
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, now).is_some());
    }

    /// RFC 1034 section 3.6.2: a CNAME excludes every other type at that name.
    /// A name that becomes an alias must stop answering with its old address,
    /// rather than serving both until the old entry expires.
    #[test]
    fn a_cname_clears_the_other_types_at_its_name() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 2), now);
        cache.insert(Generation::INITIAL, mail(EXAMPLE, 300), now);
        cache.insert(Generation::INITIAL, alias(EXAMPLE, 300), now);

        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, now).is_none(),
            "the old address outlived the alias that replaced it"
        );
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, now).is_none());
        assert!(cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_some());
    }

    /// And the other way. A name that stops being an alias must stop answering
    /// with the alias.
    #[test]
    fn another_type_clears_a_cname_at_its_name() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, alias(EXAMPLE, 300), now);
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);

        assert!(cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_none());
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_some());
    }

    /// RFC 4343: `EXAMPLE.com` and `example.COM` are one name.
    #[test]
    fn case_does_not_make_a_second_entry() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);

        assert!(
            cache
                .get(&key(b"\x07example\x03com\x00"), RecordType::A, now)
                .is_some(),
            "a lookup missed its own entry over case"
        );
    }

    /// ADR-004: an entry from an older configuration is stale whatever its TTL
    /// says, and the lookup missing is what makes that true.
    #[test]
    fn a_new_generation_does_not_see_the_old_entries() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), now);

        let next = CacheKey::new(name(EXAMPLE), Class::IN, Generation::new(1));
        assert!(cache.get(&next, RecordType::A, now).is_none());
    }

    /// Expiry is lazy: a dead entry is absent to a lookup and replaced by the
    /// next write at that name. Reclaiming the dead entries of **other** names
    /// is eviction's job, which the next slice adds, because a sweep of the
    /// shard on every insert costs the size of the shard under its write lock.
    #[test]
    fn an_expired_entry_is_replaced_by_the_next_write_at_that_name() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 60, 3), stored);

        let later = stored + Duration::from_secs(120);
        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, later).is_none(),
            "an expired entry answered a lookup"
        );

        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 60, 1), later);
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("live");
        assert_eq!(
            hit.set.count(),
            1,
            "the expired set was merged with the new one"
        );
        assert_eq!(cache.len(), 1);
    }

    /// A dead type at a name is dropped when that name is written again, so a
    /// name whose types come and go does not grow without limit.
    #[test]
    fn a_write_drops_the_dead_types_at_its_own_name() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(Generation::INITIAL, mail(EXAMPLE, 60), stored);
        let bytes = cache.accounted_bytes();

        let later = stored + Duration::from_secs(120);
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), later);

        assert!(cache.get(&key(EXAMPLE), RecordType::MX, later).is_none());
        assert!(
            cache.accounted_bytes() < bytes,
            "the dead MX set is still accounted for"
        );
    }

    /// The names must land in more than one shard, or the sharding is a
    /// decoration and every lookup queues on one lock. Asserting only that the
    /// names are all present would pass with a mask that reaches shard zero
    /// alone.
    #[test]
    fn names_are_spread_over_the_shards() {
        let cache = Cache::with_shards(4, TtlLimits::default());
        let now = Instant::now();
        let mut used = std::collections::HashSet::new();

        for n in 0..64u8 {
            let label = format!("host{n}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x03com\x00");
            cache.insert(Generation::INITIAL, addresses(&wire, 300, 1), now);
            used.insert(cache.shard_index(&key(&wire)));
        }

        assert_eq!(cache.len(), 64, "a name was lost between the shards");
        assert!(used.len() > 1, "64 names reached {} shard of 4", used.len());
        assert!(cache.accounted_bytes() > 0);
    }

    /// A count that is not a power of two would leave shards unreachable,
    /// because the index is a mask rather than a modulo.
    #[test]
    fn the_shard_count_is_rounded_up_to_a_power_of_two() {
        assert_eq!(Cache::with_shards(3, TtlLimits::default()).shards.len(), 4);
        assert_eq!(Cache::with_shards(0, TtlLimits::default()).shards.len(), 1);
        assert_eq!(
            Cache::with_shards(16, TtlLimits::default()).shards.len(),
            16
        );
    }

    /// A reader whose clock reading is older than the writer's must not be told
    /// a TTL longer than the one that arrived. Two threads produce this
    /// ordering without either being wrong: the reader took its timestamp
    /// first and the writer inserted afterwards.
    #[test]
    fn a_served_ttl_never_exceeds_the_one_that_arrived() {
        let cache = cache();
        let earlier = Instant::now();
        let stored = earlier + Duration::from_secs(10);
        cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), stored);

        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, earlier)
            .expect("a hit");
        assert_eq!(
            hit.ttl.seconds(),
            300,
            "the served TTL grew past the stored one"
        );
    }

    /// The set decides where it is stored, so a caller cannot file records for
    /// one name under another name's key. This is the invariant that used to
    /// depend on the caller passing a matching pair.
    #[test]
    fn records_are_stored_at_their_own_name() {
        let cache = cache();
        let now = Instant::now();
        let other = b"\x05other\x03com\x00";
        cache.insert(Generation::INITIAL, addresses(other, 300, 1), now);

        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_none());
        assert!(cache.get(&key(other), RecordType::A, now).is_some());
    }

    /// The class travels with the records for the same reason.
    #[test]
    fn the_class_of_the_records_is_the_class_of_the_key() {
        let cache = cache();
        let now = Instant::now();
        let chaos = RecordSet::new(vec![Record::new(
            name(EXAMPLE),
            Class::CH,
            Ttl::new(300).unwrap(),
            RData::Cname(name(b"\x05other\x03com\x00")),
        )])
        .unwrap();
        cache.insert(Generation::INITIAL, chaos, now);

        assert!(cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_none());
        let in_chaos = CacheKey::new(name(EXAMPLE), Class::CH, Generation::INITIAL);
        assert!(cache.get(&in_chaos, RecordType::CNAME, now).is_some());
    }
}
