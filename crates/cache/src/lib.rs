//! The level 1 cache: answers held in memory so one question is not asked
//! upstream twice.
//!
//! Concrete and synchronous. A memory lookup takes a few hundred
//! nanoseconds and cannot fail, be cancelled, or time out. A trait that also
//! had to describe a network call would give every caller the failure modes of
//! the slowest implementation, on the path where the fast one is the point.
//!
//! Every method takes the current time as an argument. That removes a hidden
//! dependency on the clock and makes a 24 hour maximum time to live (TTL)
//! testable in microseconds.

mod shard;
mod sketch;
pub mod snapshot;
mod spans;
pub mod telemetry;

use std::collections::HashMap;
/// The hasher of names, which picks the shard and the counters of the sketch. Seeded at random,
/// for the reason on [`Cache`]'s field. The tests of this crate use one fixed seed instead, so a
/// test about which name the sketch counts as what gets the same counters on every run: a random
/// seed made one test fail about one run in seventy, through names that shared counters by chance.
/// The test `the_shard_hash_is_seeded` holds the hasher of a server to a random seed.
#[cfg(not(test))]
type NameHasher = SeededHasher;
/// The hasher of names in a server, seeded at random for each cache.
type SeededHasher = std::collections::hash_map::RandomState;
#[cfg(test)]
type NameHasher = std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dns_proto::{Class, Name, RecordType};
use tadoru_core::{
    BadAnswer, CacheKey, Denial, Fault, Generation, Kept, NegativeAnswer, PartRoute, Partition,
    Prefetch, RecordSet, Validation, Value,
};

use shard::{Denied, Failure, Incoming, Moment, Shard};

/// `TtlLimits` holds two of these and they are public, so a caller that cannot
/// name the type cannot build one. Re-exported rather than asking every caller
/// to depend on `dns-proto` for one type it does not otherwise use.
pub use dns_proto::Ttl;

pub use spans::{Fill, MAX_SPAN_TTL, Span, ZoneSpans};

/// The longest an Indeterminate answer lives, and the longest a Secure one lives while the clock is
/// unconfirmed: 30 seconds. The cause is this server's own and ends soon. A longer life keeps data
/// nobody could judge after the cause ends, and a shorter one sends every query upstream while it
/// lasts.
pub const INDETERMINATE_TTL: Duration = Duration::from_secs(30);

/// A clamped TTL, capped by the lifetime the chase allows and by [`INDETERMINATE_TTL`] for a
/// state this server could not decide. After the clamp, so an operator's minimum never lifts a
/// set past its signatures. Public for the store of tailored answers in `pipeline`, which owes its
/// answers the same bounds.
pub fn kept_ttl(clamped: Ttl, kept: Kept) -> Ttl {
    let mut ttl = kept.ttl().map_or(clamped, |most| clamped.min(most));
    if matches!(kept.validation(), Validation::Indeterminate(_)) {
        let most = u32::try_from(INDETERMINATE_TTL.as_secs()).unwrap_or(u32::MAX);
        ttl = ttl.min(Ttl::new(most).unwrap_or(Ttl::ZERO));
    }
    ttl
}

/// The seconds a Secure set has left before its earliest signature ends, at `wall`, or `None` for
/// a value with no signature to read. `Ttl::ZERO` where the signature already ended.
///
/// Serial time arithmetic, which RFC 1982 defines and RFC 4034 section 3.1.5 gives the expiration
/// field. The difference is read as a signed number, so a time that wrapped past 2106 still
/// compares.
fn signed_left(value: &Value, validation: Validation, wall: u32) -> Option<Ttl> {
    if validation != Validation::Secure {
        return None;
    }
    let of =
        |rrsig: &dns_proto::Rrsig<'_>| (rrsig.signature_expiration().wrapping_sub(wall)) as i32;
    let signed = |record: &dns_proto::Record<'static>| match &record.rdata {
        dns_proto::RData::Rrsig(rrsig) => Some(of(rrsig)),
        _ => None,
    };
    // Every signature the entry holds: those of the set and of its proof, and for a denial those of
    // its SOA and of every set of its proof. A wildcard set goes out with its proof, so the proof
    // ends the stale window as the set does.
    let left = match value {
        Value::Positive(set) => set
            .signatures()
            .iter()
            .map(of)
            .chain(set.proof_records(Ttl::ZERO).iter().filter_map(signed))
            .min(),
        Value::NameDoesNotExist(denial) | Value::NoRecordsOfThisType(denial) => denial
            .evidence()
            .to_records()
            .iter()
            .filter_map(signed)
            .min(),
        Value::Failed | Value::Bogus(_) => return None,
    };
    // A Secure entry with no signature to read is not served stale. The one such entry is a CNAME
    // that a DNAME made, and the signature that covers it is on the DNAME, in another entry.
    let Some(left) = left else {
        return Some(Ttl::ZERO);
    };
    Some(match left > 0 {
        true => Ttl::new(u32::try_from(left).unwrap_or(u32::MAX)).unwrap_or(Ttl::ZERO),
        false => Ttl::ZERO,
    })
}

/// What one write stores beside its value: the lifetime, the tick it was used at, and its DNSSEC
/// state.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stored {
    pub(crate) ttl: Ttl,
    pub(crate) expires_at: Instant,
    pub(crate) tick: u64,
    pub(crate) validation: Validation,
}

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
    /// The longest a bare denial lives: an NXDOMAIN or a NODATA with no SOA, which gives it no
    /// lifetime of its own. Zero keeps none,
    /// which is what RFC 2308 section 5 advises and the default. `maximum` caps it, and `minimum`
    /// never raises it.
    pub denial_without_soa: Ttl,
}

impl TtlLimits {
    /// Seconds in a day, the default maximum.
    const DAY: u32 = 86_400;

    /// Apply both bounds to a TTL as it arrived.
    ///
    /// Public for the store of tailored answers in `pipeline`, which holds its answers apart from
    /// this cache and owes them the same bounds.
    pub fn clamp(&self, ttl: Ttl) -> Ttl {
        ttl.max(self.minimum).min(self.maximum)
    }

    /// The lifetime of a bare denial before the cap of its proof: the limit, capped by `maximum`.
    fn bare(&self) -> Ttl {
        self.denial_without_soa.min(self.maximum)
    }

    /// The pair of `minimum` and `maximum` as one number, so it can live in one atomic.
    ///
    /// Both bounds are read together on every insert, and a configuration
    /// change writes both. Two atomics would let an insert read the new floor
    /// with the old ceiling, which is a pair of rules that never held together.
    /// One word cannot tear. `denial_without_soa` has an atomic of its own, because a `Ttl` takes
    /// 31 bits and three do not fit in one word. [`Cache::reload`] says why a torn read of the two
    /// cannot keep a bare denial past the limits.
    const fn to_bits(self) -> u64 {
        ((self.minimum.seconds() as u64) << 32) | self.maximum.seconds() as u64
    }

    /// The pair back from [`TtlLimits::to_bits`], with the limit of a bare denial beside it.
    fn from_bits(bits: u64, denial_without_soa: Ttl) -> Self {
        let seconds = |value: u64| Ttl::new(value as u32).unwrap_or(Ttl::ZERO);
        Self {
            minimum: seconds(bits >> 32),
            maximum: seconds(bits & u64::from(u32::MAX)),
            denial_without_soa,
        }
    }
}

impl Default for TtlLimits {
    fn default() -> Self {
        Self {
            // No floor. An operator who wants one sets it, and then knows they
            // asked for it.
            minimum: Ttl::ZERO,
            maximum: Ttl::new(Self::DAY).unwrap_or(Ttl::ZERO),
            // None, as RFC 2308 section 5 advises. An operator who wants them sets a time.
            denial_without_soa: Ttl::ZERO,
        }
    }
}

/// How long an answer outlives its time to live, and the time to live it is
/// served with then (RFC 8767).
///
/// One word in one atomic, for the reason [`TtlLimits`] gives: a lookup reads both, a reload writes
/// both, and two atomics let a lookup read a pair that never held together. The fields are private,
/// unlike those of `TtlLimits`, because a window with an answer time to live of zero is a pair RFC
/// 8767 section 4 forbids, and the project asks for a type that cannot hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleLimits {
    /// How long past its time to live an answer is kept. Zero turns serve-stale
    /// off.
    window: Ttl,
    /// The time to live a stale answer goes out with. Never zero where `window`
    /// is not.
    answer: Ttl,
}

impl StaleLimits {
    /// A zero window, which is serve-stale off. The tests that do not serve stale pass it, so they
    /// keep testing what they tested.
    pub const OFF: Self = Self {
        window: Ttl::ZERO,
        answer: Ttl::ZERO,
    };

    /// The pair, or `None` for a window with an answer time to live of zero.
    pub fn new(window: Ttl, answer: Ttl) -> Option<Self> {
        match window != Ttl::ZERO && answer == Ttl::ZERO {
            true => None,
            false => Some(Self { window, answer }),
        }
    }

    /// How long past its time to live an answer is kept.
    pub fn window(self) -> Ttl {
        self.window
    }

    /// The time to live a stale answer goes out with.
    pub fn answer(self) -> Ttl {
        self.answer
    }

    /// The window as a span of time, which is what the sweep adds to an expiry.
    fn span(self) -> Duration {
        Duration::from_secs(u64::from(self.window.seconds()))
    }

    const fn to_bits(self) -> u64 {
        ((self.window.seconds() as u64) << 32) | self.answer.seconds() as u64
    }

    /// The pair back from [`StaleLimits::to_bits`]. Only `to_bits` writes the
    /// word, so the pair it reads is one `new` accepted.
    fn from_bits(bits: u64) -> Self {
        let seconds = |value: u64| Ttl::new(value as u32).unwrap_or(Ttl::ZERO);
        Self {
            window: seconds(bits >> 32),
            answer: seconds(bits & u64::from(u32::MAX)),
        }
    }
}

/// One value with the moment it stops being usable.
///
/// Not `Clone`, because of the atomic below. Nothing needs to clone one: a
/// lookup takes a count of the record set and leaves the entry where it is.
#[derive(Debug)]
pub struct Cached {
    pub value: Value,
    /// Computed once, on insert. Comparing an instant on every read is cheaper
    /// than subtracting one.
    pub expires_at: Instant,
    /// What was stored, after the clamp. A served TTL is never more than this,
    /// however the caller's clock compares with the one that inserted.
    pub ttl: Ttl,
    pub validation: Validation,
    /// When this entry was last useful, in milliseconds since the cache was
    /// built. Eviction picks the smallest of a sample.
    ///
    /// Atomic and written with a relaxed store, so a hit stays on the shard's
    /// **read** lock. Exact least-recently-used order would need a write for
    /// every read, which is the contention sharding exists to avoid. A store
    /// that races with another is not a problem here: both are timestamps of a
    /// real use, and either is a truthful answer.
    last_used: AtomicU64,
    /// Whether a prefetch was started for this entry, which allows one per life.
    /// False on every write, because a
    /// write stores a new `Cached`. Swapped under the shard's read lock, so a
    /// hit stays on it. A stale read ignores it.
    claimed: AtomicBool,
    /// Whether a client's hit read this entry in its life, which the late counter of the prefetch
    /// reads. False on every write, and set by [`Cache::mark_asked`] alone: every other read, the
    /// walk's among them, leaves it. The mark loads it first and stores only where it is false, so
    /// a popular entry costs no second write per hit. Not the timestamp in `last_used`, because a
    /// hit in the millisecond of the write reads as none there.
    asked: AtomicBool,
}

impl Cached {
    fn is_live(&self, now: Instant) -> bool {
        now < self.expires_at
    }

    /// Whether `now` is before the end of the stale window after this entry's
    /// time to live. Checked, because the window is a number of seconds from a
    /// file: an end past what the clock can hold is no end. Found by review.
    ///
    /// A bare denial has no window, so its life ends the window too. This one test is what serving
    /// stale, the sweep, the browse and the snapshot read, so none of them keeps a bare denial
    /// past its lifetime. The prefetch reads
    /// [`Cache::peek`] and [`Cache::claim`], which read the life and not the window.
    fn within(&self, now: Instant, window: Duration) -> bool {
        let window = match self.is_bare() {
            true => Duration::ZERO,
            false => window,
        };
        self.expires_at
            .checked_add(window)
            .is_none_or(|end| now < end)
    }

    /// Whether this entry is a bare denial: an NXDOMAIN or a NODATA with no SOA.
    fn is_bare(&self) -> bool {
        match &self.value {
            Value::NameDoesNotExist(denial) | Value::NoRecordsOfThisType(denial) => {
                denial.soa.is_none()
            }
            Value::Positive(_) | Value::Failed | Value::Bogus(_) => false,
        }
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

    /// What a fresh read of this entry gives.
    fn fresh_hit(&self, now: Instant) -> Hit {
        Hit {
            value: self.value.clone(),
            ttl: self.remaining(now),
            validation: self.validation,
            freshness: Freshness::Fresh,
            stored: self.ttl,
            expires_at: self.expires_at,
        }
    }

    /// What a read that takes stale data gives of this entry, which [`NameEntry::get_or_stale`]
    /// judged `freshness`. A fresh entry gives what is left. A stale one gives the stale answer
    /// time to live, no longer than its signatures last where it is Secure, and nothing at all
    /// once they ended.
    fn stale_hit(
        &self,
        freshness: Freshness,
        stale: StaleLimits,
        wall: u32,
        now: Instant,
    ) -> Option<Hit> {
        let ttl = match freshness {
            Freshness::Fresh => self.remaining(now),
            Freshness::Stale => match signed_left(&self.value, self.validation, wall) {
                // Past its signatures, so nothing serves it.
                Some(Ttl::ZERO) => return None,
                Some(left) => stale.answer().min(left),
                None => stale.answer(),
            },
        };
        Some(Hit {
            ttl,
            freshness,
            ..self.fresh_hit(now)
        })
    }

    /// Take the one claim of this entry's life, where it holds records and `rule` makes it due.
    /// For an entry that a fresh read just gave under the lock of its shard, so it is live and it
    /// is the entry read: the two other tests of [`Cache::claim`] hold.
    fn claim_due(&self, rule: Prefetch, now: Instant) -> bool {
        matches!(self.value, Value::Positive(_))
            && rule.due(self.ttl, self.expires_at.saturating_duration_since(now))
            && !self.claimed.swap(true, Ordering::Relaxed)
    }

    fn heap_size(&self) -> usize {
        self.value.heap_size()
    }

    fn touch(&self, tick: u64) {
        self.last_used.store(tick, Ordering::Relaxed);
    }

    fn last_used(&self) -> u64 {
        self.last_used.load(Ordering::Relaxed)
    }
}

/// Everything cached about one name.
///
/// One value per name rather than one per name and type, so a name-wide denial and a per-type
/// answer are written together under one lock and cannot disagree.
///
/// The map is private. A caller that could reach in could store a set of one
/// type under the key of another, and then a lookup for A would answer with
/// MX records.
#[derive(Debug, Default)]
pub struct NameEntry {
    types: HashMap<RecordType, Cached>,
    /// Set by an NXDOMAIN, and cleared by anything that proves the name exists.
    /// Beside the per-type entries rather than under a reserved type, so a
    /// crafted question cannot collide with it and so the two are written
    /// together under one lock.
    denial: Option<Cached>,
    /// Questions at this name that could not be answered (RFC 9520 section 3.2).
    ///
    /// Beside the data rather than in its place. A failure stored under its type in `types` threw
    /// away the expired record set there, which is the stale answer serve-stale answers with.
    /// A `Vec`, because a name holds one or two at most
    /// and an empty one allocates nothing.
    failures: Vec<(RecordType, Cached)>,
    /// How many types the allocation of `types` holds before it must resize, kept as the shard
    /// keeps the slots of its map (`shard.rs`). A tombstone lowers the capacity of the map and
    /// frees nothing, so the capacity alone counted the entry short.
    type_slots: usize,
}

impl NameEntry {
    /// Store a set under its own type, replacing whatever was there.
    ///
    /// The type comes from the set rather than from an argument, so the two
    /// cannot disagree.
    ///
    /// A CNAME excludes every other type at the same name (RFC 1034 section 3.6.2, restated in RFC
    /// 2181 section 10.1), so storing one clears the rest and storing anything else clears the
    /// CNAME. Without that, a name that changed from an address to an alias would keep answering
    /// with the old address until the old entry expired. DNSSEC lets signatures and denial records
    /// sit beside a CNAME. Signatures travel inside each set and denials live in the span store, so
    /// the rule needs no exception for them.
    fn insert(&mut self, set: Arc<RecordSet>, stored: Stored) {
        let rtype = set.rtype();
        self.put(rtype, Value::Positive(set), stored);
    }

    /// Store a value under one type, and apply the rules that say what it
    /// displaces.
    ///
    /// One mutation, because the entries it clears are fields of this same
    /// value. That is what makes an interleaving impossible rather than
    /// unlikely: there is no pair of writes to order.
    fn put(&mut self, rtype: RecordType, value: Value, stored: Stored) {
        let Stored {
            ttl,
            expires_at,
            tick,
            validation,
        } = stored;
        // A CNAME excludes every other type at the same name (RFC 1034 section 3.6.2, restated in
        // RFC 2181 section 10.1). So a positive CNAME set clears everything stored beside it, and
        // every other write removes a positive CNAME set: records of another type and a NODATA of
        // one both say the name is not an alias. Without that, a name that changed either way would
        // answer one type as an alias and another with what it held before, until the older entry
        // expired. DNSSEC lets signatures and denial records sit beside a CNAME. Signatures travel
        // inside each set and denials live in the span store, so the rule needs no exception for
        // them.
        //
        // A write displaces what it contradicts, and only that. A NODATA for
        // the CNAME type contradicts nothing stored beside it, so it displaces
        // nothing: applying the CNAME rule to it let one query for
        // (name, CNAME) erase every cached type at the name, an eviction any
        // client can order with one packet. And a stored NODATA for the CNAME
        // type agrees with every non-CNAME write, so those leave it in place.
        // Both found by review.
        //
        // A failure goes where the data it stood in for goes. The write under a type replaced the
        // failure of that type when both lived in `types`, and a positive CNAME and a denial
        // cleared every type. So the list is cleared by those writes and by no others, and a
        // cache without serve-stale behaves as it did.
        self.failures.retain(|(failed, _)| *failed != rtype);
        if rtype == RecordType::CNAME {
            if matches!(value, Value::Positive(_)) {
                self.types.clear();
                self.failures.clear();
            }
        } else if self
            .types
            .get(&RecordType::CNAME)
            .is_some_and(|cname| matches!(cname.value, Value::Positive(_)))
        {
            self.types.remove(&RecordType::CNAME);
        }

        // Anything stored under a type says the name exists, so a name-wide
        // denial cannot stand beside it.
        self.denial = None;

        self.types.insert(
            rtype,
            Cached {
                value,
                expires_at,
                ttl,
                validation,
                // A new entry counts as just used. Starting at zero would make
                // every newcomer the first thing evicted.
                last_used: AtomicU64::new(tick),
                claimed: AtomicBool::new(false),
                asked: AtomicBool::new(false),
            },
        );
        self.type_slots = self.type_slots.max(self.types.capacity());
    }

    /// Store the fact that one question could not be answered.
    ///
    /// It clears nothing, which is what separates it from every other write
    /// here. A failure says the asking did not work, not that the name changed:
    /// erasing a cached alias or a cached denial would throw away real
    /// knowledge to record the absence of some. Found by review.
    ///
    /// Nor does it touch the data stored under its own type. That data has expired, or the question
    /// would not have been asked, and it is what a stale answer is read from.
    ///
    /// `value` is `Failed`, or the whole answer that failed validation, and `stored` gives the
    /// entry its state.
    fn fail(&mut self, rtype: RecordType, value: Value, stored: Stored) {
        let Stored {
            ttl,
            expires_at,
            tick,
            validation,
        } = stored;
        let failure = Cached {
            value,
            expires_at,
            ttl,
            validation,
            last_used: AtomicU64::new(tick),
            claimed: AtomicBool::new(false),
            asked: AtomicBool::new(false),
        };
        match self
            .failures
            .iter_mut()
            .find(|(failed, _)| *failed == rtype)
        {
            Some((_, held)) => *held = failure,
            None => self.failures.push((rtype, failure)),
        }
    }

    /// Store the fact that this name does not exist, for any type.
    ///
    /// Every per-type entry goes with it. The name has ceased to exist, so
    /// anything remembered about its types is a statement about a name that is
    /// not there.
    fn deny(&mut self, denial: Denial, stored: Stored) {
        let Stored {
            ttl,
            expires_at,
            tick,
            validation,
        } = stored;
        self.types.clear();
        self.failures.clear();
        self.denial = Some(Cached {
            value: Value::NameDoesNotExist(Box::new(denial)),
            expires_at,
            ttl,
            validation,
            last_used: AtomicU64::new(tick),
            claimed: AtomicBool::new(false),
            asked: AtomicBool::new(false),
        });
    }

    /// What this name says about one type.
    ///
    /// The per-type entry first, because it is the more specific answer, then a
    /// failure of the type, and the name-wide denial after both. That is the
    /// order the one slot in `types` gave when a failure lived there, so a
    /// failure at a name still answers before an alias there is followed. A
    /// denial that is still live while a type is also stored cannot happen:
    /// each write clears the other.
    fn get(&self, rtype: RecordType, now: Instant, tick: u64) -> Option<&Cached> {
        // Each candidate is tested for life before the next is considered. The
        // obvious spelling picks one and then tests it, which lets an entry
        // that has expired hide a denial that has not.
        let entry = self
            .types
            .get(&rtype)
            .filter(|entry| entry.is_live(now))
            .or_else(|| {
                self.failures
                    .iter()
                    .find(|(failed, entry)| *failed == rtype && entry.is_live(now))
                    .map(|(_, entry)| entry)
            })
            .or_else(|| self.denial.as_ref().filter(|entry| entry.is_live(now)))?;
        entry.touch(tick);
        Some(entry)
    }

    /// What this name says about one type, fresh or inside the stale window.
    ///
    /// Two places, in order: the data of the type, then the denial. Never a
    /// failure, which [`NameEntry::get`] reads between them. A live entry is
    /// fresh, and an entry past its time to live and before `now` passes
    /// `window` is stale. Data and a denial cannot both stand, because each
    /// write clears the other.
    fn get_or_stale(
        &self,
        rtype: RecordType,
        now: Instant,
        window: Duration,
        tick: u64,
    ) -> Option<(&Cached, Freshness)> {
        let judged = |entry: &Cached| match entry.is_live(now) {
            true => Some(Freshness::Fresh),
            false => entry.within(now, window).then_some(Freshness::Stale),
        };
        let (entry, freshness) = self
            .types
            .get(&rtype)
            .and_then(|entry| Some((entry, judged(entry)?)))
            .or_else(|| {
                self.denial
                    .as_ref()
                    .and_then(|entry| Some((entry, judged(entry)?)))
            })?;
        entry.touch(tick);
        Some((entry, freshness))
    }

    /// The values a snapshot writes: the data of each type and the denial, live or inside the
    /// stale window, and never a failure. `kept` says
    /// which entries to write, which is where the caller applies the window and the moment
    /// `store_names` came on.
    fn saved(
        &self,
        mut kept: impl FnMut(Option<RecordType>, &Cached) -> Option<snapshot::Saved>,
    ) -> Vec<snapshot::Saved> {
        let slots = self
            .types
            .iter()
            .map(|(rtype, entry)| (Some(*rtype), entry))
            .chain(self.denial.as_ref().map(|entry| (None, entry)));
        slots
            .filter_map(|(slot, entry)| kept(slot, entry))
            .collect()
    }

    /// Whether the name holds data: an entry of a type, or a denial. A name with failures alone
    /// holds none, which is what a restore reads to know it may file beside them.
    fn holds_data(&self) -> bool {
        !self.types.is_empty() || self.denial.is_some()
    }

    /// File a restored value beside what the name holds, without the rules of an ordinary write:
    /// under `slot`, or as the denial of the name where `slot` is `None`. The failures stay,
    /// because they are newer than the file, and the restored value stands behind them as the stale
    /// answer. Both marks of the prefetch start clear, as for any write.
    fn restore(
        &mut self,
        slot: Option<RecordType>,
        value: Value,
        ttl: Ttl,
        expires_at: Instant,
        validation: Validation,
        tick: u64,
    ) {
        let cached = Cached {
            value,
            expires_at,
            ttl,
            validation,
            last_used: AtomicU64::new(tick),
            claimed: AtomicBool::new(false),
            asked: AtomicBool::new(false),
        };
        match slot {
            Some(rtype) => {
                self.types.insert(rtype, cached);
                self.type_slots = self.type_slots.max(self.types.capacity());
            }
            None => self.denial = Some(cached),
        }
    }

    /// The entry stored under `rtype`, live or not. The prefetch claim reads it.
    fn typed(&self, rtype: RecordType) -> Option<&Cached> {
        self.types.get(&rtype)
    }

    /// Mark the live entries of `rtypes` here as asked for by a client in their life. Each one is
    /// loaded first and stored only where it is not marked yet, so a popular entry costs no second
    /// write per hit.
    fn mark(&self, rtypes: &[RecordType], now: Instant) {
        for rtype in rtypes {
            if let Some(entry) = self.typed(*rtype)
                && entry.is_live(now)
                && !entry.asked.load(Ordering::Relaxed)
            {
                entry.asked.store(true, Ordering::Relaxed);
            }
        }
    }

    /// The name-wide denial alone, where it is live.
    ///
    /// A failure of one type clears nothing, so a failure and a denial can stand together, and
    /// [`NameEntry::get`] answers with the failure. A reader asking whether the name exists at all
    /// asks this instead.
    ///
    /// A bare denial is not given: each reader of this asks about a name below this one (RFC 8020),
    /// and a bare denial answers its own name alone (`Cache::denial`).
    fn denial(&self, now: Instant, tick: u64) -> Option<&Cached> {
        let entry = self
            .denial
            .as_ref()
            .filter(|entry| entry.is_live(now) && !entry.is_bare())?;
        entry.touch(tick);
        Some(entry)
    }

    /// The most recent use of anything at this name.
    ///
    /// A name is evicted whole, so what matters is whether **any** of its types
    /// is in use. Taking the oldest instead would evict a name whose addresses
    /// are asked for constantly because its mail record is not.
    ///
    /// The denial and the failures count as well, so a name that holds only one
    /// of them is as old as its last use rather than older than anything. The
    /// first version read `types` alone, so a denied name that clients kept
    /// asking about was the first thing eviction took. Found by review.
    fn last_used(&self) -> u64 {
        self.types
            .values()
            .chain(self.denial.as_ref())
            .chain(self.failures.iter().map(|(_, entry)| entry))
            .map(Cached::last_used)
            .max()
            .unwrap_or(0)
    }

    /// Drop what has expired. Called on insert, which is the lazy sweep: an
    /// entry past its TTL is absent to a lookup and gone on the next write.
    ///
    /// A record set and a denial are kept for `window` past their TTL, which is
    /// the stale window of serve-stale.
    /// A lookup of fresh data still reads them as absent. A failure is not data
    /// about the name, so it has no window and goes where its own lifetime ends.
    fn expire(&mut self, now: Instant, window: Duration) {
        let kept = |entry: &Cached| entry.within(now, window);
        let before = self.types.len();
        self.types.retain(|_, entry| kept(entry));
        // A removal can leave a tombstone, and a map with tombstones and no slot left grows at its
        // next insert with no type more. A map of a few types is cheap to move, so it is moved
        // into a new one of the same size, which has none.
        if self.types.len() < before && self.types.capacity() < self.type_slots {
            let old = std::mem::take(&mut self.types);
            let mut types =
                HashMap::with_capacity_and_hasher(self.type_slots, old.hasher().clone());
            types.extend(old);
            self.types = types;
            self.type_slots = self.types.capacity();
        }
        self.denial.take_if(|entry| !kept(entry));
        self.failures.retain(|(_, entry)| entry.is_live(now));
    }

    /// Take out what answers the names below this one: the denial of the whole name (RFC 8020)
    /// and a DNAME, which rewrites every name below its owner. True where either went. A flush of
    /// a name below calls it, because either of them otherwise answers that name the same after
    /// the flush.
    fn trim_above(&mut self) -> bool {
        let denied = self.denial.take().is_some();
        // A positive set alone. A NODATA for the DNAME type answers nothing below the name.
        let rewritten = self
            .types
            .get(&RecordType::DNAME)
            .is_some_and(|dname| matches!(dname.value, Value::Positive(_)));
        if rewritten {
            self.types.remove(&RecordType::DNAME);
        }
        denied || rewritten
    }

    /// Take out every bare denial: the denial of the whole name and each NODATA, where it has no
    /// SOA. True where one went. The reload that lowers their limit calls it.
    fn drop_bare(&mut self) -> bool {
        let denied = self.denial.take_if(|entry| entry.is_bare()).is_some();
        let before = self.types.len();
        self.types.retain(|_, entry| !entry.is_bare());
        denied || self.types.len() < before
    }

    /// Whether nothing at all is stored here.
    fn is_empty(&self) -> bool {
        self.types.is_empty() && self.denial.is_none() && self.failures.is_empty()
    }

    /// Whether a browse shows anything here: data or a denial inside the stale window, or a live
    /// failure. What the lazy sweep has not reached yet is not shown.
    fn shows(&self, now: Instant, window: Duration) -> bool {
        self.types
            .values()
            .chain(self.denial.as_ref())
            .any(|entry| entry.within(now, window))
            || self.failures.iter().any(|(_, entry)| entry.is_live(now))
    }

    /// What a browse shows of this name: one entry per type, in the order of the type number, and
    /// the denial of the whole name. A value is shown live, or stale inside the stale window, and a
    /// failure only while it lives. Where stale data and a failure of one type stand together, the
    /// stale data is shown, because that is what a client gets. Nothing is touched, so a browse
    /// does not make a name look used.
    fn surveyed(
        &self,
        now: Instant,
        stale: StaleLimits,
    ) -> (
        Vec<tadoru_core::cached::Entry>,
        Option<tadoru_core::cached::NameDenied>,
    ) {
        use tadoru_core::cached::{Entry, Kind, NameDenied};
        // The time to live a client is told, and whether it is stale, or `None` where a browse
        // does not show the value. A stale value goes out with the stale answer time to live.
        let shown = |entry: &Cached| match entry.is_live(now) {
            true => Some((entry.remaining(now), false)),
            false => entry
                .within(now, stale.span())
                .then_some((stale.answer(), true)),
        };
        let with_ttl = |record: &dns_proto::Record<'static>, ttl: Ttl| {
            let mut record = record.clone();
            record.ttl = ttl;
            record
        };
        let mut entries: Vec<Entry> = Vec::new();
        for (rtype, entry) in &self.types {
            let Some((ttl, stale)) = shown(entry) else {
                continue;
            };
            let kind = match &entry.value {
                Value::Positive(set) => Kind::Records(set.to_records(ttl)),
                Value::NoRecordsOfThisType(denial) => Kind::NoRecords {
                    soa: denial.soa.as_ref().map(|soa| with_ttl(soa, ttl)),
                },
                // None of them is stored under a type, so none is shown as one.
                Value::NameDoesNotExist(_) | Value::Failed | Value::Bogus(_) => continue,
            };
            entries.push(Entry {
                rtype: *rtype,
                kind,
                ttl,
                stale,
                validation: entry.validation,
                stub: None,
                forward: None,
            });
        }
        for (rtype, entry) in &self.failures {
            let shown_already = entries.iter().any(|shown| shown.rtype == *rtype);
            if entry.is_live(now) && !shown_already {
                entries.push(Entry {
                    rtype: *rtype,
                    kind: Kind::Failed,
                    ttl: entry.remaining(now),
                    stale: false,
                    validation: entry.validation,
                    stub: None,
                    forward: None,
                });
            }
        }
        entries.sort_by_key(|entry| entry.rtype.value());
        let denied = self.denial.as_ref().and_then(|entry| {
            let (ttl, stale) = shown(entry)?;
            let Value::NameDoesNotExist(denial) = &entry.value else {
                return None;
            };
            Some(NameDenied {
                soa: denial.soa.as_ref().map(|soa| with_ttl(soa, ttl)),
                ttl,
                stale,
                validation: entry.validation,
            })
        });
        (entries, denied)
    }

    /// Whether this name holds a live denial of the whole name that reaches the names below it,
    /// without touching it. A bare denial does not reach them, as [`Cache::denial`] says.
    fn denies(&self, now: Instant) -> bool {
        self.denial
            .as_ref()
            .is_some_and(|entry| entry.is_live(now) && !entry.is_bare())
    }

    /// Whether anything is stored under `rtype`, live or not. For the tests.
    #[cfg(test)]
    fn holds(&self, rtype: RecordType) -> bool {
        self.types.contains_key(&rtype)
    }

    /// What this name will occupy once `value_bytes` of values under `types` more types are
    /// written, counting every one of the types as new. Its table of types grows as std grows it,
    /// and the rest is as it stands. An upper bound of what the entry measures after the write,
    /// for a check that comes before it.
    fn after_adding(&self, value_bytes: usize, types: usize) -> usize {
        let now =
            shard::map_bytes::<RecordType, Cached>(self.type_slots.max(self.types.capacity()));
        let total = self.types.len() + types;
        let grown = if total == 0 {
            0
        } else {
            shard::type_table(total)
        };
        self.heap_size() - now + grown.max(now) + value_bytes
    }

    /// What this name occupies: its type map at every bucket it holds, its failure list, and what
    /// each value owns. A function of the entry alone, so the reads before and after a write agree.
    fn heap_size(&self) -> usize {
        shard::map_bytes::<RecordType, Cached>(self.type_slots.max(self.types.capacity()))
            + self.failures.capacity() * size_of::<(RecordType, Cached)>()
            + self
                .types
                .values()
                .chain(self.denial.as_ref())
                .chain(self.failures.iter().map(|(_, entry)| entry))
                .map(Cached::heap_size)
                .sum::<usize>()
    }
}

/// Whether a hit was inside its time to live.
///
/// An enum rather than a flag, because `stale: false` at a call site says nothing, and the project
/// asks for the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Past its time to live and inside the stale window. [`Hit::ttl`] is then
    /// the stale answer time to live rather than what is left, which is zero.
    Stale,
}

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub value: Value,
    /// What is left, which is what the client must be told. The stale answer
    /// time to live where the hit is stale.
    pub ttl: Ttl,
    pub validation: Validation,
    /// `Fresh` from every reader but [`Cache::get_or_stale`].
    pub freshness: Freshness,
    /// The time to live the entry was stored with, after the clamps, which is how
    /// long it lives. The prefetch rule reads it.
    pub stored: Ttl,
    /// When the entry's time to live ends. The prefetch rule reads what is left,
    /// and [`Cache::claim`] names the entry by it.
    pub expires_at: Instant,
}

impl Hit {
    /// The records, when the answer was a positive one.
    pub fn set(&self) -> Option<&RecordSet> {
        match &self.value {
            Value::Positive(set) => Some(set),
            _ => None,
        }
    }
}

/// A client's read with prefetch on: the rule of the prefetch, and the state of an entry that the
/// reader drops after the read.
///
/// The pipeline drops an entry that the clock gate made once the gate trusts the clock, and such a
/// read is a miss. A miss marks nothing, so the read must know the state before it marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientRead {
    pub prefetch: Prefetch,
    /// The state of an answer that the reader drops: `Indeterminate(Clock)` once the clock gate
    /// trusts the clock, and `None` where it drops nothing.
    pub dropped: Option<Validation>,
}

impl ClientRead {
    /// Whether the answer `hit` stands for the client, so its name is marked as asked: it is no
    /// failure, and its state is not the one the reader drops.
    pub fn stands(&self, hit: &Hit) -> bool {
        !matches!(hit.value, Value::Failed | Value::Bogus(_))
            && Some(hit.validation) != self.dropped
    }
}

/// How one [`Cache::lookup`] reads, and what it does beside the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupMode {
    /// Live data. The name counts once for admission, as [`Cache::record`] counts it.
    Fresh,
    /// Live data, counted as `Fresh`. A positive answer of the type asked that this rule makes due
    /// takes the one claim of its entry's life, as [`Cache::claim`] takes it.
    Claiming(Prefetch),
    /// `Claiming` by the rule of the read, at the name a client asked for. An answer that stands
    /// ([`ClientRead::stands`]) also marks the live entries of the type asked and of CNAME at the
    /// name as asked, as [`Cache::mark_asked`] marks them.
    Asked(ClientRead),
    /// Live or stale data, as [`Cache::get_or_stale`] reads it. `wall` is the time signatures are
    /// judged against, in seconds since 1970. Counts, claims and marks nothing.
    Stale { wall: u32 },
}

/// What one [`Cache::lookup`] found at a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupResult {
    /// What answers the type asked: its records, a denial or a failure. `claimed` says whether
    /// this read took the claim of the entry.
    Answer { hit: Hit, claimed: bool },
    /// Nothing answers the type, and the name holds this under CNAME, which carries the question
    /// on where it is one alias.
    Alias(Hit),
    /// Nothing at the name, for the type or for CNAME.
    Nothing,
}

/// What [`Cache::peek`] finds: the times of an entry, whether it is positive, the target where it
/// is an alias, and the two flags of prefetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peek {
    /// Whether the entry holds records, rather than a denial or a failure.
    pub positive: bool,
    /// The one target of an alias, where the entry is a positive CNAME set of one record.
    pub target: Option<dns_proto::Name<'static>>,
    /// Whether the entry is inside its time to live.
    pub live: bool,
    /// The time to live it was stored with.
    pub stored: Ttl,
    /// When its time to live ends.
    pub expires_at: Instant,
    /// Whether a prefetch was started in its life.
    pub claimed: bool,
    /// Whether a client's hit read it in its life.
    pub asked: bool,
}

/// What a restore did, name by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Restored {
    /// Names filed.
    pub filed: usize,
    /// Names left alone, because they held data an answer after the start brought.
    pub kept: usize,
    /// Values past the stale window, or at a moment the clock cannot give.
    pub expired: usize,
    /// Names admission or the size limit refused.
    pub not_admitted: usize,
    /// Names not reached, because a flush stopped the restore.
    pub flushed: usize,
}

/// What a flush removed from the cache. The other stores
/// count what they removed themselves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    /// Names that lost something.
    pub answers: usize,
    /// Zones that lost their spans, each the spans of one zone on one route.
    pub spans: usize,
}

/// Why a whole snapshot was refused at the restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RestoreRefusal {
    /// The wall clock reads earlier than the write, which a machine with no real-time clock does at
    /// a start. Every expiry in the file would be read against the wrong moment.
    #[error("the clock reads earlier than the moment the snapshot was written")]
    ClockBehind,
}

/// A set that no other holder shares, for an entry to hold.
///
/// Each entry counts the whole block of its set, so two entries that shared one would count one
/// allocation twice. A set the decoder read is held by its snapshot alone and moves in as it is. A
/// set that another holder also has, such as a clone of the snapshot restored into another part,
/// is copied, and the copy owns no spare room.
fn own(mut set: Arc<RecordSet>) -> Arc<RecordSet> {
    match Arc::get_mut(&mut set) {
        Some(_) => set,
        None => Arc::new(RecordSet::clone(&set)),
    }
}

/// The wall-clock seconds of `at`, by its distance from the pair `now` and `wall`, rounded down.
fn wall_seconds(at: Instant, now: Instant, wall: Duration) -> i64 {
    let moment = match at.checked_duration_since(now) {
        Some(ahead) => wall.saturating_add(ahead),
        None => wall.saturating_sub(now.saturating_duration_since(at)),
    };
    i64::try_from(moment.as_secs()).unwrap_or(i64::MAX)
}

/// The monotonic expiry and the stored time to live of a restored value, or `None` where it is
/// past the stale window or at a moment the clock cannot give.
fn restored_expiry(
    saved: &snapshot::Saved,
    now: Instant,
    wall: Duration,
    window: Duration,
    maximum: Ttl,
) -> Option<(Instant, Ttl)> {
    let expires = Duration::from_secs(u64::try_from(saved.expires).ok()?);
    let ttl = saved.ttl.min(maximum);
    match expires.checked_sub(wall) {
        // Live: what is left, rounded down against the exact wall clock, and never more than the
        // running ceiling allows.
        Some(left) => {
            let left = Duration::from_secs(left.as_secs().min(u64::from(ttl.seconds())));
            Some((now.checked_add(left)?, ttl))
        }
        // Past its time to live: it keeps its place in the window, so the window ends where it
        // ended before the stop.
        None => {
            let ago = wall.saturating_sub(expires);
            if ago >= window {
                return None;
            }
            Some((now.checked_sub(ago)?, ttl))
        }
    }
}

/// A shard's write lock. A poisoned lock means another thread panicked while holding it. The cache
/// is a copy of somebody else's data, so the answer is to carry on with what is there.
fn writing<T>(shard: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    match shard.write() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A shard's read lock, on the same terms as [`writing`].
fn reading<T>(shard: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    match shard.read() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The cache.
///
/// Cheap to share: the shards are behind their own locks, so two threads
/// reading different names never meet.
#[derive(Debug)]
pub struct Cache {
    shards: Vec<RwLock<Shard>>,
    /// The operator's TTL bounds, as one word so the pair cannot tear.
    ///
    /// Atomic rather than fixed at construction, because changing them must not
    /// mean building a new cache: a new cache is an empty one, and emptying the
    /// cache is what hot reload exists to avoid.
    limits: AtomicU64,
    /// [`TtlLimits::denial_without_soa`], in seconds, beside the word of the pair, because three
    /// do not fit in one. [`Cache::insert_bare_denial`] reads both under the lock of its shard.
    denial_without_soa: AtomicU32,
    /// The stale window and the stale answer time to live, as one word for the
    /// same reason as `limits`. Read at each write, so a new window applies to
    /// every name at its next write rather than to what arrives after it.
    stale_limits: AtomicU64,
    /// Where the entries' timestamps count from. An `Instant` cannot be turned
    /// into a number on its own, and eviction needs one it can store in an
    /// atomic, so every entry records milliseconds since this moment.
    origin: Instant,
    /// Seeded once, per cache, and randomly. An unseeded hash is the same on
    /// every machine, so somebody who wanted to could compute a list of names
    /// that all land on one shard and turn a sharded cache back into a single
    /// lock. The maps inside the shards randomize their own hashing; this is
    /// the choice of shard, which they do not cover.
    hasher: NameHasher,
    /// The NSEC and NSEC3 spans of proven denials, by zone.
    /// A sixteenth of the bytes, beside the
    /// shards of answers rather than inside them, because a span answers names that no entry holds.
    spans: spans::Spans,
    /// The highest generation that [`Cache::next_generation`] gave.
    issued: AtomicU64,
    /// The highest trust epoch that [`Cache::next_epoch`] gave.
    epochs: AtomicU64,
    /// Where a test pauses the store of a bare denial and the reload, to hold their races in order.
    #[cfg(test)]
    pause: Pause,
}

/// A point where a test can pause the store of a bare denial or the reload.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Point {
    /// [`Cache::insert_bare_denial`], before it takes the write lock of its shard.
    BeforeLock,
    /// [`Cache::bare_ttl`], under the lock of the shard, right after it read the limits.
    Read,
    /// [`Cache::reload`], between the store of the limit of a bare denial and the store of the pair.
    Between,
    /// [`Cache::reload`], after both stores and before the pass over the shards.
    Published,
}

/// What a test runs at each [`Point`]. Private to the tests of this crate, so no build of the
/// server holds it.
#[cfg(test)]
#[derive(Default)]
struct Pause(std::sync::Mutex<Option<Hook>>);

/// The function a test runs at a [`Point`].
#[cfg(test)]
type Hook = std::sync::Arc<dyn Fn(Point) + Send + Sync>;

#[cfg(test)]
impl std::fmt::Debug for Pause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pause")
    }
}

#[cfg(test)]
impl Pause {
    fn set(&self, at: impl Fn(Point) + Send + Sync + 'static) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(at));
    }

    /// Run the hook at `point`. The mutex goes before the call, so a hook that waits holds no lock
    /// but the one of its point.
    fn at(&self, point: Point) {
        let hook = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }
}

/// The parts of the cache that a browse shows: the shared part of the current generation, and the
/// part of each stub and of each forward at its trust epoch.
/// Hashed by the apex of the stub and by the suffix of
/// the forward, so a key is held to its part in one lookup while a shard is read.
#[derive(Debug, Clone, Default)]
pub struct Shown {
    /// The generation of the shared part, apart, so the key of most names is held to its part with
    /// no hash.
    shared: Option<Generation>,
    stubs: std::collections::HashMap<Name<'static>, (Generation, u64)>,
    /// The part of each forward, by its suffix: its generation and its trust epoch.
    forwards: std::collections::HashMap<Name<'static>, (Generation, u64)>,
}

impl Shown {
    /// The parts `parts`. A stub or a forward names one part: its generation and its trust epoch.
    pub fn new(parts: &[Partition<'_>]) -> Self {
        let mut shown = Self::default();
        for part in parts {
            match &part.route {
                PartRoute::Stub(apex) => {
                    shown
                        .stubs
                        .insert(apex.clone().into_owned(), (part.generation, part.epoch));
                }
                PartRoute::Forward(suffix) => {
                    shown
                        .forwards
                        .insert(suffix.clone().into_owned(), (part.generation, part.epoch));
                }
                PartRoute::Shared => shown.shared = Some(part.generation),
            }
        }
        shown
    }

    /// Whether `key` is of one of the parts.
    pub(crate) fn holds(&self, key: &CacheKey<'_>) -> bool {
        match &key.route {
            PartRoute::Shared => key.epoch == 0 && self.shared == Some(key.generation),
            PartRoute::Stub(apex) => self.stubs.get(apex) == Some(&(key.generation, key.epoch)),
            PartRoute::Forward(suffix) => {
                self.forwards.get(suffix) == Some(&(key.generation, key.epoch))
            }
        }
    }

    /// Whether the spans of a zone proven on `via` under `generation` are of one of the parts: the
    /// shared part for every route but a stub's and a forward's, the part of the stub at its epoch,
    /// and the part of the forward at its epoch. Every forward has a part, so the spans of a
    /// forward missing from `parts` are of no part shown, at any epoch. The first version read them
    /// with the shared part at epoch 0, which a forward that does not validate once shared, so the
    /// totals of the shared part counted the spans of an epoch that no lookup reads any more. Found
    /// by review.
    pub(crate) fn holds_spans(&self, via: &tadoru_core::Via<'_>, generation: Generation) -> bool {
        match via {
            tadoru_core::Via::Stub(apex, epoch) => {
                self.stubs.get(apex) == Some(&(generation, *epoch))
            }
            tadoru_core::Via::Forward(suffix, epoch) => match self.forwards.get(suffix) {
                Some(part) => *part == (generation, *epoch),
                None => false,
            },
            tadoru_core::Via::Upstream => self.shared == Some(generation),
        }
    }
}

impl Cache {
    /// The shard count when the machine cannot say how many cores it has.
    const FALLBACK_SHARDS: usize = 8;

    /// The shards for each core. A bench of eight threads over a Zipf spread of names, each lookup
    /// counted for admission and then read, measured 1, 2, 4 and 8 on a shared machine with a load
    /// of 6 to 17, and the measure was inconclusive. The median favored 4 shards for each core
    /// (86 ns a lookup against 109 ns for 1), but the noise between rounds was larger than that gap.
    /// So the count stays at 1 for each core, because that changes nothing. It is not shown to be as
    /// fast as 4.
    const SHARDS_PER_CORE: usize = 1;

    /// The fewest bytes of answers that a shard gets where the count goes past one shard for each
    /// core. A shard has a budget floor of its own and lets one name take a sixteenth of its
    /// budget. So a small cache split many ways accounts for more than the operator set, and it
    /// refuses a large answer that a shard of one core keeps. Below this, the count stays at one
    /// shard for each core.
    const SPREAD_SHARD_BYTES: usize = 1024 * 1024;

    /// The shard count of a cache of `bytes` on a machine of `cores`, with `per_core` shards asked
    /// for each core: one shard for each core at the least, as many as `per_core` asks where each
    /// keeps [`Cache::SPREAD_SHARD_BYTES`] of answers, and a power of two, because the index is a
    /// mask. A server asks [`Cache::SHARDS_PER_CORE`].
    fn shard_count(cores: usize, per_core: usize, bytes: usize) -> usize {
        let cores = cores.max(1);
        let least = cores.next_power_of_two();
        let wanted = cores.saturating_mul(per_core).next_power_of_two();
        let room = Self::split(bytes).0 / Self::SPREAD_SHARD_BYTES;
        // The largest power of two at or below the room, or none where a shard of that size does
        // not fit once.
        let room = room.checked_ilog2().map_or(0, |power| 1 << power);
        wanted.min(room).max(least)
    }

    /// What RFC 9520 section 3.2 allows a cached failure to live for.
    const MIN_FAILURE: Ttl = match Ttl::new(1) {
        Some(ttl) => ttl,
        None => Ttl::ZERO,
    };
    const MAX_FAILURE: Ttl = match Ttl::new(300) {
        Some(ttl) => ttl,
        None => Ttl::ZERO,
    };

    /// The smallest budget a shard is given.
    ///
    /// A shard has a fixed cost before it holds anything: the smallest counting
    /// table is `MIN_WIDTH * ROWS` bytes, and a bound below the cost of
    /// enforcing it cannot be met. A caller asking for less gets this rather
    /// than a cache that sits over its limit while empty.
    ///
    /// The number is set by the other rule rather than by that cost. No name
    /// may take more than a sixteenth of a shard, so a shard has to be sixteen
    /// times the size of an entry worth keeping. An entry with one small record
    /// set accounts for a few hundred bytes, so a sixteenth of 32 kibibytes is
    /// comfortably more than one. A smaller floor passes its own arithmetic and
    /// then refuses every name that arrives, which review found in the first
    /// version at 4 kibibytes.
    const MIN_SHARD_BYTES: usize = 32 * 1024;

    /// What the cache may account for, in bytes, when nobody says otherwise.
    ///
    /// 64 mebibytes holds a homelab's working set several times over and is a small part of the
    /// smallest machine this server targets. The setting `cache_bytes` replaces it.
    pub const DEFAULT_BYTES: usize = 64 * 1024 * 1024;

    /// Build a cache sized for this machine.
    ///
    /// The shard count is not configuration. One lock over everything
    /// serializes every lookup on a machine with ten cores, and the right
    /// number of shards is a property of the machine rather than a preference,
    /// so a wrong value is worse than no choice. The count is set here, at the start, from the
    /// cores, and from `bytes` where more than one shard for each core is asked
    /// (`Cache::shard_count`). A reload keeps it, because a new count is a new cache, and a new
    /// cache is an empty one.
    pub fn new(limits: TtlLimits, stale: StaleLimits, bytes: usize) -> Self {
        let cores = std::thread::available_parallelism()
            .map_or(Self::FALLBACK_SHARDS, std::num::NonZeroUsize::get);
        Self::with_shards(
            Self::shard_count(cores, Self::SHARDS_PER_CORE, bytes),
            limits,
            stale,
            bytes,
        )
    }

    /// The same, with the shard count named.
    ///
    /// Private, and it stays private. Tests inside this crate need a fixed
    /// number to reason about, and an operator does not.
    fn with_shards(shards: usize, limits: TtlLimits, stale: StaleLimits, bytes: usize) -> Self {
        // Rounded up here rather than trusted from the caller. The index is a
        // mask, so a count of three would leave one shard unreachable and the
        // cache would still look like it worked.
        let shards = shards.max(1).next_power_of_two();
        let (bytes, span_bytes) = Self::split(bytes);
        // Split evenly. A shard cannot spend another shard's share without a
        // number they both write to, which is the global lock this design does
        // not have. Names spread over the shards, so the shares fill together.
        let budget = (bytes / shards).max(Self::MIN_SHARD_BYTES);
        Self {
            shards: (0..shards)
                .map(|_| RwLock::new(Shard::new(budget)))
                .collect(),
            limits: AtomicU64::new(limits.to_bits()),
            denial_without_soa: AtomicU32::new(limits.denial_without_soa.seconds()),
            stale_limits: AtomicU64::new(stale.to_bits()),
            origin: Instant::now(),
            hasher: NameHasher::default(),
            spans: spans::Spans::new(span_bytes),
            issued: AtomicU64::new(0),
            epochs: AtomicU64::new(0),
            #[cfg(test)]
            pause: Pause::default(),
        }
    }

    /// The bytes of the answers and the bytes of the spans, out of what the operator allows. The
    /// spans take a sixteenth, at least `Spans::MIN_BYTES`.
    fn split(bytes: usize) -> (usize, usize) {
        let spans = bytes / 16;
        (bytes - spans, spans.max(spans::Spans::MIN_BYTES))
    }

    /// The TTL bounds in force right now.
    pub fn limits(&self) -> TtlLimits {
        let bare = self.denial_without_soa.load(Ordering::Relaxed);
        TtlLimits::from_bits(
            self.limits.load(Ordering::Relaxed),
            Ttl::new(bare).unwrap_or(Ttl::ZERO),
        )
    }

    /// The largest snapshot a load reads, in bytes: four times the budget this cache runs with.
    /// The shard count times the budget of one shard,
    /// and not the setting, because a small setting on many cores gives a larger cache.
    pub fn snapshot_limit(&self) -> u64 {
        let shard = match self.shards.first().map(RwLock::read) {
            Some(Ok(shard)) => shard.budget(),
            Some(Err(poisoned)) => poisoned.into_inner().budget(),
            None => 0,
        };
        (shard as u64)
            .saturating_mul(self.shards.len() as u64)
            .saturating_mul(4)
    }

    /// The bytes of a snapshot of `generation`, one shard at a time under its read lock.
    ///
    /// Lookups run beside the walk, and an insert into a shard waits for the walk of that shard
    /// alone. The wall clock and the monotonic clock are read once, as a pair, and each expiry
    /// becomes wall-clock seconds by its distance from that pair, rounded down. What is left is
    /// capped at the stored time to live, because an entry inserted during the walk expires later
    /// than the pair allows. A value past the stale window, a failure, and an entry that arrived
    /// before `since` stay out. `since` is the moment `store_names` last came on, so no name asked
    /// while it was off reaches the disk. `identity` and `anchors` go into the header as they are.
    pub fn write_snapshot(
        &self,
        generation: Generation,
        forwards: &[Partition<'_>],
        identity: Vec<u8>,
        anchors: Vec<u8>,
        since: Option<Instant>,
    ) -> Vec<u8> {
        snapshot::encode(&self.snapshot_of(generation, forwards, identity, anchors, since))
    }

    /// The snapshot that [`Cache::write_snapshot`] encodes.
    ///
    /// Each set in it is a count of the set its entry holds, and not a copy. So the snapshot costs
    /// little beside the cache, and the read lock of each shard is held for the walk and the counts
    /// alone. A set that the cache replaces or evicts while the snapshot lives stays allocated, at
    /// its full size and outside the count of the cache, until the snapshot is dropped at the end
    /// of the write.
    fn snapshot_of(
        &self,
        generation: Generation,
        forwards: &[Partition<'_>],
        identity: Vec<u8>,
        anchors: Vec<u8>,
        since: Option<Instant>,
    ) -> snapshot::Snapshot {
        // The wall clock first. A pause between the two reads then makes the wall moment earlier
        // than the monotonic one, so an entry loses the pause rather than gaining it. Found by
        // review.
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let now = Instant::now();
        let written = i64::try_from(wall.as_secs()).unwrap_or(i64::MAX);
        let window = self.stale_limits().span();
        let tick = self.tick(now);
        let mut blocks = Vec::new();
        for shard in &self.shards {
            let shard = match shard.read() {
                Ok(shard) => shard,
                Err(poisoned) => poisoned.into_inner(),
            };
            shard.blocks(
                generation,
                forwards,
                &mut blocks,
                |slot, entry| {
                    if !entry.within(now, window) {
                        return None;
                    }
                    // A Secure set with no signature of its own is the CNAME a DNAME made, and the
                    // signature that covers it lives on the DNAME, in another entry. The file
                    // cannot say so, and a load drops such a set, so it stays out here.
                    if entry.validation == Validation::Secure
                        && matches!(&entry.value, Value::Positive(set) if set.signatures().is_empty())
                    {
                        return None;
                    }
                    // A Bogus answer is a failure entry, and the snapshot writes no failure. An
                    // Indeterminate one is a fact about one moment of this server: the clock it did
                    // not trust, or the trust point it had lost.
                    // A negative trust anchor's
                    // answer was never proved, and the entry that let it through can be gone from
                    // the file the next start reads.
                    if matches!(
                        entry.validation,
                        Validation::Bogus(_)
                            | Validation::Indeterminate(_)
                            | Validation::Insecure(tadoru_core::Unsigned::Operator)
                    ) {
                        return None;
                    }
                    // The format has no place for the records that prove a denial, or for those
                    // that prove how a wildcard made a set. An entry that carries them stays out,
                    // rather than coming back without them.
                    let proved = match &entry.value {
                        Value::NoRecordsOfThisType(denial) | Value::NameDoesNotExist(denial) => {
                            !denial.evidence().is_empty()
                        }
                        Value::Positive(set) => set.proof().is_some(),
                        Value::Failed | Value::Bogus(_) => false,
                    };
                    if proved {
                        return None;
                    }
                    let arrived = entry
                        .expires_at
                        .checked_sub(Duration::from_secs(u64::from(entry.ttl.seconds())));
                    // At the moment itself is out too, so no answer can sit on the boundary.
                    if let (Some(since), Some(arrived)) = (since, arrived)
                        && arrived <= since
                    {
                        return None;
                    }
                    // Kinds 2 and 3 carry the SOA of a denial, and the format has no kind without
                    // one. So a bare denial stays out, and a restart loses it.
                    let held = match &entry.value {
                        // A count of the set, and no copy of it.
                        Value::Positive(set) => snapshot::Held::Records(Arc::clone(set)),
                        Value::NoRecordsOfThisType(denial) => snapshot::Held::NoRecords {
                            rtype: slot?,
                            soa: denial.soa.clone()?,
                        },
                        Value::NameDoesNotExist(denial) => snapshot::Held::NoName {
                            soa: denial.soa.clone()?,
                        },
                        Value::Failed | Value::Bogus(_) => return None,
                    };
                    let expires = wall_seconds(entry.expires_at, now, wall)
                        .min(written.saturating_add(i64::from(entry.ttl.seconds())));
                    Some(snapshot::Saved {
                        held,
                        ttl: entry.ttl,
                        expires,
                        validation: entry.validation,
                    })
                },
                tick,
            );
        }
        snapshot::Snapshot {
            written,
            identity,
            anchors,
            blocks,
        }
    }

    /// File each name of `snapshot` under `generation`.
    /// A name of the part of a forward goes into the part of the same suffix in `forwards`, the
    /// forwards that run, at its trust epoch. A name of a suffix that no forward runs at is counted
    /// `not_admitted`, because no query would read it.
    ///
    /// The rules, in the order of that file. A clock behind the write refuses the whole file. A name
    /// that holds data here is left alone, because an answer that arrived after the start is newer.
    /// A name with failures alone takes the file's values beside them. A live value keeps what is
    /// left, capped by the running `maximum_ttl`, and the running `minimum_ttl` does not apply. A
    /// value past its time to live keeps its place in the stale window, and one past the window is
    /// counted `expired`. The admission count and the last use come back. Admission and the size
    /// limit apply as to any insert. `going` answers false where a flush happened, and the restore
    /// then stops and counts the rest `flushed`.
    ///
    /// The snapshot is taken by value, and each set moves into the cache rather than being copied.
    /// A set that a clone of the snapshot also holds is copied, so no two entries share one.
    /// The records of a block go once it is filed. The list of blocks stays until the end, and
    /// it holds no record.
    pub fn restore(
        &self,
        snapshot: snapshot::Snapshot,
        generation: Generation,
        forwards: &[Partition<'_>],
        mut going: impl FnMut() -> bool,
    ) -> Result<Restored, RestoreRefusal> {
        let now = Instant::now();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        if (wall.as_secs() as i128) < i128::from(snapshot.written) {
            return Err(RestoreRefusal::ClockBehind);
        }
        let window = self.stale_limits().span();
        let maximum = self.limits().maximum;
        let tick = self.tick(now);
        let mut restored = Restored::default();
        let blocks = snapshot.blocks.len();
        for (at, block) in snapshot.blocks.into_iter().enumerate() {
            // The decoder refuses a block the cache could not hold, and a snapshot built by hand
            // passed no decoder. So the rule is asked again here. Found by review.
            if !snapshot::holdable(&block) {
                restored.not_admitted += 1;
                continue;
            }
            // The part of the name: the shared part, or the part of its forward that runs.
            let part = match &block.forward {
                None => Partition::from(generation),
                Some(suffix) => {
                    let found = forwards.iter().find(|part| {
                        part.generation == generation && part.route.forward() == Some(suffix)
                    });
                    match found {
                        Some(part) => part.clone(),
                        None => {
                            restored.not_admitted += 1;
                            continue;
                        }
                    }
                }
            };
            let mut values = Vec::new();
            for saved in block.values {
                let Some((expires_at, ttl)) = restored_expiry(&saved, now, wall, window, maximum)
                else {
                    restored.expired += 1;
                    continue;
                };
                let (slot, value) = match saved.held {
                    snapshot::Held::Records(set) => (Some(set.rtype()), Value::Positive(own(set))),
                    snapshot::Held::NoRecords { rtype, soa } => (
                        Some(rtype),
                        Value::NoRecordsOfThisType(Box::new(Denial::new(soa))),
                    ),
                    snapshot::Held::NoName { soa } => {
                        (None, Value::NameDoesNotExist(Box::new(Denial::new(soa))))
                    }
                };
                // A Secure set keeps its signatures, and a signature ends at its expiration (RFC
                // 4035 section 5.3.3). So a set past its earliest one is dropped, and the rest are
                // capped by what is left of it.
                // Wrapping, as the serial time of RFC 1982 does, rather than stopping at 2106.
                let seconds = wall.as_secs() as u32;
                let signed = signed_left(&value, saved.validation, seconds);
                let (expires_at, ttl) = match signed {
                    Some(Ttl::ZERO) => {
                        restored.expired += 1;
                        continue;
                    }
                    Some(left) => {
                        let ttl = ttl.min(left);
                        let ends = now + Duration::from_secs(u64::from(ttl.seconds()));
                        (expires_at.min(ends), ttl)
                    }
                    None => (expires_at, ttl),
                };
                values.push((slot, value, ttl, expires_at, saved.validation));
            }
            if values.is_empty() {
                continue;
            }
            let key = CacheKey::within(block.name, block.class, &part);
            let hash = self.counted(&key);
            let idle_tick = tick.saturating_sub(u64::from(block.idle).saturating_mul(1_000));
            // Asked last before the lock, so a flush that starts while this name is built stops the
            // restore before it is filed. Not under the lock, because `going` can itself flush.
            if !going() {
                restored.flushed = blocks - at;
                break;
            }
            let mut shard = match self.shard_for(&key).write() {
                Ok(shard) => shard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if shard.holds_data(&key) {
                restored.kept += 1;
                continue;
            }
            for _ in 0..block.wanted {
                shard.record(hash);
            }
            // The last use comes back as the restore's moment less the idle time, so the eviction
            // sample still finds the cold names first. The shard itself works at the real moment.
            let filed = shard.restore(key, hash, values, Moment { now, window, tick }, idle_tick);
            match filed {
                true => restored.filed += 1,
                false => restored.not_admitted += 1,
            }
        }
        Ok(restored)
    }

    /// The stale window and answer time to live in force right now.
    pub fn stale_limits(&self) -> StaleLimits {
        StaleLimits::from_bits(self.stale_limits.load(Ordering::Relaxed))
    }

    /// Put new bounds and a new size in force, keeping what is stored.
    ///
    /// Called when a generation activates. Entries already
    /// held keep the TTL they were stored with: a bound applies to what arrives
    /// after it, and rewriting the expiry of what is already cached would mean
    /// walking every shard to enforce a number that was not in force when the
    /// answer came.
    ///
    /// The size is enforced now rather than at the next insert. An operator who
    /// lowers it does it because the machine is short of memory.
    ///
    /// A new stale window applies at once, because the sweep reads it at each
    /// write. `stale_ttl = 0` then drops an expired set at the next write of
    /// its name.
    ///
    /// The bare denials are the exception to the first rule. Where the limit of a bare denial or
    /// `maximum` is lower than before, every bare denial goes: the limits are published first, and
    /// then each shard drops its own under its write lock, in the pass that sets its budget. A
    /// store of one reads the limits under the same lock. So a store that takes it after the pass
    /// reads the new limits, and what a store wrote before the pass, by any limits, goes with it.
    /// The two atomics can tear, and a store can read the new limit with the old `maximum`. That
    /// is why either one going down drops them: with neither going down, each value a store can
    /// read is at or below the new one.
    ///
    /// One writer at a time. The binary calls it from the commit of a revision, under the lock of
    /// the write path, and the drop compares with the limits of the reload before. Two at once
    /// could each read the limits of the other as the old ones.
    pub fn reload(&self, limits: TtlLimits, stale: StaleLimits, bytes: usize) {
        // The limit of a bare denial first, so the read that a test pauses between the two is the
        // torn one the drop must answer for: the new limit with the old `maximum`.
        let bare = self
            .denial_without_soa
            .swap(limits.denial_without_soa.seconds(), Ordering::Relaxed);
        #[cfg(test)]
        self.pause.at(Point::Between);
        let before = TtlLimits::from_bits(
            self.limits.swap(limits.to_bits(), Ordering::Relaxed),
            Ttl::new(bare).unwrap_or(Ttl::ZERO),
        );
        self.stale_limits.store(stale.to_bits(), Ordering::Relaxed);
        #[cfg(test)]
        self.pause.at(Point::Published);
        // With no limit before or after, no bare denial is held and none can come during this
        // reload, so the walk is skipped. A limit of 0 before alone does not do:
        // a store between the two stores can read the new limit with the old `maximum`.
        let none = before.denial_without_soa == Ttl::ZERO && limits.denial_without_soa == Ttl::ZERO;
        let lowered = !none
            && (limits.denial_without_soa < before.denial_without_soa
                || limits.maximum < before.maximum);

        let (bytes, span_bytes) = Self::split(bytes);
        self.spans.set_budget(span_bytes);
        let budget = (bytes / self.shards.len()).max(Self::MIN_SHARD_BYTES);
        let tick = self.tick(Instant::now());
        for shard in &self.shards {
            let mut shard = match shard.write() {
                Ok(shard) => shard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if lowered {
                shard.drop_bare();
            }
            shard.set_budget(budget, tick);
        }
    }

    /// Milliseconds since this cache was built.
    ///
    /// Saturating, because a caller can pass a moment before the cache existed
    /// and the answer is then "as old as anything can be", which is true.
    fn tick(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.origin).as_millis()).unwrap_or(u64::MAX)
    }

    /// Store a set of records.
    ///
    /// `now` is when the answer **arrived**, because that is when its TTL
    /// starts counting down (RFC 1035 section 3.2.1). A set that arrived with a
    /// TTL of zero is not stored at all: RFC 2181 section 8 makes that "use
    /// this for the transaction in hand and do not remember it".
    ///
    /// `kept` is the DNSSEC state of the set, which no ordinary write can make Bogus.
    /// A Secure set with no signatures is refused,
    /// unless `kept` marks it as a CNAME that a DNAME made. The lifetime the chase allows caps the
    /// TTL after the clamp, so no minimum lifts a set past its signatures, and an Indeterminate set
    /// lives [`INDETERMINATE_TTL`] at most.
    ///
    /// `partition` is the generation, and the route of the stub that answered where a stub did.
    pub fn insert<'p>(
        &self,
        partition: impl Into<Partition<'p>>,
        set: RecordSet,
        kept: Kept,
        now: Instant,
    ) -> bool {
        let partition = partition.into();
        // Before the clamp, not after. A TTL of zero is an instruction rather
        // than a small number: use this answer for the transaction in hand and
        // do not remember it (RFC 2181 section 8). Clamping first would let a
        // minimum turn that instruction into thirty seconds of storage.
        if set.ttl() == Ttl::ZERO {
            return false;
        }
        // Only a CNAME can be one a DNAME made.
        let made = kept.synthesized() && set.rtype() == RecordType::CNAME;
        let unsigned = set.signatures().is_empty() && !made;
        if kept.validation() == Validation::Secure && unsigned {
            return false;
        }
        let ttl = kept_ttl(self.limits().clamp(set.ttl()), kept);
        let expires_at = now + Duration::from_secs(u64::from(ttl.seconds()));

        // The key is built from the set rather than passed in. A caller with
        // both in hand can hand over a key for one name and records for
        // another, and the lookup would then answer a question nobody asked.
        // A set is stored at the name its records are at, which is also what
        // makes an alias chain work: the target's records live under the
        // target's name.
        let key = CacheKey::within(set.name().clone(), set.class(), &partition);

        // A lock that is poisoned means another thread panicked while holding
        // it. The cache is a copy of somebody else's data, so the answer is to
        // carry on with what is there rather than to spread the panic.
        let mut shard = match self.shard_for(&key).write() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.insert(
            Incoming {
                hash: self.counted(&key),
                key,
                set,
                ttl,
                expires_at,
                validation: kept.validation(),
            },
            Moment {
                now,
                window: self.stale_limits().span(),
                tick: self.tick(now),
            },
        )
    }

    /// Tell the admission policy that a name was wanted.
    ///
    /// Separate from [`Cache::get`], and the caller's job, because a name is
    /// wanted once per **query** however many lookups the answer takes. An
    /// answer behind an alias is a chain of lookups at several names, and
    /// counting each of them would make an uncached name score twice where a
    /// cached one scores once. A newcomer would then beat a resident it should
    /// have lost to.
    ///
    /// A caller that never calls this leaves every name at a count of zero, and
    /// a full cache then admits nothing new.
    pub fn record(&self, key: &CacheKey<'_>) {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.record(self.counted(key));
    }

    /// How often this name looks to have been asked for.
    ///
    /// The admission policy's own number, rounded up by collisions and never
    /// down. Reading it says whether a name would survive a full cache, which
    /// is what makes the counting rule in [`Cache::record`] testable and is the
    /// number an operator would want when asking why something was not kept.
    pub fn times_asked(&self, key: &CacheKey<'_>) -> u8 {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.times_asked(self.counted(key))
    }

    /// Store a negative answer.
    ///
    /// `ttl` is the lifetime RFC 2308 section 5 gives it, which the caller has
    /// already worked out from the SOA: the smaller of that record's own time
    /// to live and its MINIMUM field. It is clamped here like any other, so an
    /// operator's ceiling applies to a denial as it does to an answer.
    ///
    /// `rtype` is `None` for an NXDOMAIN, which denies every type at the name,
    /// and `Some(type)` for a NODATA, which denies one and says nothing about
    /// the rest.
    ///
    /// `kept` is its DNSSEC state, with the lifetime its proof allows, which caps the TTL after the
    /// clamp as it does for [`Cache::insert`].
    ///
    /// A bare denial, with no SOA, is refused: `false`, and nothing is stored.
    pub fn deny<'p>(
        &self,
        partition: impl Into<Partition<'p>>,
        answer: &NegativeAnswer,
        kept: Kept,
        now: Instant,
    ) -> bool {
        let partition = partition.into();
        // A bare denial has no SOA to give it a lifetime (RFC 2308 section 5), so this call stores
        // none.
        if answer.ttl == Ttl::ZERO || answer.denial.soa.is_none() {
            return false;
        }
        let ttl = kept_ttl(self.limits().clamp(answer.ttl), kept);
        let expires_at = now + Duration::from_secs(u64::from(ttl.seconds()));
        let key = CacheKey::within(answer.name.clone(), answer.class, &partition);

        let mut shard = match self.shard_for(&key).write() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.deny(
            Denied {
                hash: self.counted(&key),
                key,
                rtype: answer.rtype,
                denial: answer.denial.clone(),
                ttl,
                expires_at,
                validation: kept.validation(),
            },
            Moment {
                now,
                window: self.stale_limits().span(),
                tick: self.tick(now),
            },
        )
    }

    /// Store a bare denial: an NXDOMAIN or a NODATA with no SOA.
    ///
    /// No SOA gives it a lifetime (RFC 2308 section 5), so `answer.ttl` is not read. It lives
    /// [`TtlLimits::denial_without_soa`], capped by `maximum` and by what `kept` allows: the
    /// lifetime of its proof, and 30 seconds for an Indeterminate state. `minimum` never raises it.
    /// A lifetime of zero stores nothing, and a denial with an SOA is refused, because
    /// [`Cache::deny`] stores that one. Both refusals answer `false`.
    ///
    /// The limits are read under the write lock of the shard, unlike [`Cache::deny`], which reads
    /// them before it. A reload that lowers the limit or `maximum` drops each bare denial under the
    /// same lock, after it published the new limits ([`Cache::reload`]). So a store that started before the
    /// reload, even one that waits for the lock, cannot keep a bare denial past the limits that run.
    pub fn insert_bare_denial<'p>(
        &self,
        partition: impl Into<Partition<'p>>,
        answer: &NegativeAnswer,
        kept: Kept,
        now: Instant,
    ) -> bool {
        if answer.denial.soa.is_some() {
            return false;
        }
        let partition = partition.into();
        let key = CacheKey::within(answer.name.clone(), answer.class, &partition);
        let hash = self.counted(&key);
        #[cfg(test)]
        self.pause.at(Point::BeforeLock);

        let mut shard = writing(self.shard_for(&key));
        let ttl = self.bare_ttl(&shard, kept);
        if ttl == Ttl::ZERO {
            return false;
        }
        shard.deny(
            Denied {
                hash,
                key,
                rtype: answer.rtype,
                denial: answer.denial.clone(),
                ttl,
                expires_at: now + Duration::from_secs(u64::from(ttl.seconds())),
                validation: kept.validation(),
            },
            Moment {
                now,
                window: self.stale_limits().span(),
                tick: self.tick(now),
            },
        )
    }

    /// The lifetime of a bare denial by the limits in force, which only a holder of the write lock
    /// of its shard can read: the guard is the proof, and nothing else reads them for a bare
    /// denial. So no caller can read them before it takes the lock, where a reload can publish a
    /// lower limit and run its pass over the shard in between. The pause of the tests sits here, at
    /// the read itself.
    fn bare_ttl(&self, _shard: &std::sync::RwLockWriteGuard<'_, Shard>, kept: Kept) -> Ttl {
        let ttl = kept_ttl(self.limits().bare(), kept);
        #[cfg(test)]
        self.pause.at(Point::Read);
        ttl
    }

    /// Store the fact that a question could not be answered at all.
    ///
    /// RFC 9520 section 3.2 requires a resolver to cache a resolution failure
    /// and to suppress the queries that would otherwise repeat it. Without
    /// that, an upstream outage becomes a flood this server aims at itself:
    /// every client retries, every retry becomes an upstream query with its own
    /// timeout, and the queue of waiting queries grows until the sockets or the
    /// memory run out.
    ///
    /// Stored under the type asked for, because it is that question that could
    /// not be answered. It is not a denial: nothing here says the name does or
    /// does not exist.
    pub fn fail<'p>(
        &self,
        partition: impl Into<Partition<'p>>,
        name: Name<'static>,
        class: Class,
        rtype: RecordType,
        ttl: Ttl,
        now: Instant,
    ) -> bool {
        let question = dns_proto::Question {
            name,
            qtype: rtype,
            qclass: class,
        };
        self.fail_with(
            partition.into(),
            question,
            Value::Failed,
            Validation::Unchecked,
            ttl,
            now,
        )
    }

    /// Store an answer that failed validation, whole, as the failure of its question.
    /// RFC 9520 section 3.4 requires the failure to
    /// be cached, and RFC 4035 section 3.2.2 gives the data to a client with CD set. Every other
    /// client meets a failure, as [`Cache::fail`] writes one, and gets SERVFAIL. The lifetime has
    /// the bounds of a failure, and the entry has no stale window.
    pub fn fail_bogus<'p>(
        &self,
        partition: impl Into<Partition<'p>>,
        question: &dns_proto::Question<'_>,
        bad: BadAnswer,
        fault: Fault,
        ttl: Ttl,
        now: Instant,
    ) -> bool {
        let question = question.clone().into_owned();
        let value = Value::Bogus(Box::new(bad));
        self.fail_with(
            partition.into(),
            question,
            value,
            Validation::Bogus(fault),
            ttl,
            now,
        )
    }

    /// The one write of a failure, held or not.
    fn fail_with(
        &self,
        partition: Partition,
        question: dns_proto::Question<'static>,
        value: Value,
        validation: Validation,
        ttl: Ttl,
        now: Instant,
    ) -> bool {
        let dns_proto::Question {
            name,
            qtype: rtype,
            qclass: class,
        } = question;
        // RFC 9520 section 3.2 bounds this one, not the operator's ceiling on
        // answers. Those bounds are about how long a **fact** may be reused; a
        // failure is not a fact about the name, and the RFC gives it its own
        // range. Passing it through the answer limits let a floor push it past
        // five minutes and a low ceiling collapse it to nothing.
        let ttl = ttl.max(Self::MIN_FAILURE).min(Self::MAX_FAILURE);
        let expires_at = now + Duration::from_secs(u64::from(ttl.seconds()));
        let key = CacheKey::within(name, class, &partition);

        let mut shard = match self.shard_for(&key).write() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.fail(
            Failure {
                hash: self.counted(&key),
                key,
                rtype,
                ttl,
                expires_at,
                value,
                validation,
            },
            Moment {
                now,
                window: self.stale_limits().span(),
                tick: self.tick(now),
            },
        )
    }

    /// Look for the records of one type at one name.
    ///
    /// Counts nothing, neither for admission nor for the metrics. See
    /// [`Cache::record`] for the first and the pipeline for the second.
    pub fn get(&self, key: &CacheKey<'_>, rtype: RecordType, now: Instant) -> Option<Hit> {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };

        shard
            .get(key, rtype, now, self.tick(now))
            .map(|entry| entry.fresh_hit(now))
    }

    /// The records of one type at one name, fresh or stale.
    ///
    /// The one way stale data leaves the cache. Every other reader answers only
    /// what is inside its time to live, and keeps the meaning it had before
    /// serve-stale. A stale hit carries
    /// the stale answer time to live, which RFC 8767 section 4 asks for. It is
    /// never a failure: a failure is not data, and a stale answer stands in for
    /// the data a failure hides. A stale read counts as a use of the name, so a
    /// name clients ask for during an outage is a name eviction keeps.
    ///
    /// `wall` is the time signatures are judged against, in seconds since 1970. The stale window of
    /// a Secure set ends at the earliest Signature Expiration it holds, and a set past that is not
    /// served at all. A stale answer served as
    /// Insecure was the other choice, and it is a quiet downgrade of a name that was signed.
    pub fn get_or_stale(
        &self,
        key: &CacheKey<'_>,
        rtype: RecordType,
        now: Instant,
        wall: u32,
    ) -> Option<Hit> {
        let stale = self.stale_limits();
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let (entry, freshness) =
            shard.get_or_stale(key, rtype, now, stale.span(), self.tick(now))?;
        entry.stale_hit(freshness, stale, wall, now)
    }

    /// Claim the one prefetch of an entry's life, and answer whether this call got it.
    ///
    /// True once per entry, only while the entry is live, and only for the entry
    /// the caller read: `expires_at` is the expiry of that hit, and another entry
    /// at the same name and type answers false. Two writes with the same expiry
    /// arrived at the same instant with the same time to live, so they are the
    /// same answer, and a claim for one is right for the other. On the shard's
    /// read lock, as the rest of a hit is.
    pub fn claim(
        &self,
        key: &CacheKey<'_>,
        rtype: RecordType,
        expires_at: Instant,
        now: Instant,
    ) -> bool {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.entry_of(key, rtype).is_some_and(|entry| {
            entry.is_live(now)
                && entry.expires_at == expires_at
                && !entry.claimed.swap(true, Ordering::Relaxed)
        })
    }

    /// Mark the live entries of `rtypes` at a name as asked for by a client in their life.
    /// A client's hit marks the name it asked: the type asked for, and an alias there. Where the
    /// name holds the answer, [`Cache::lookup`] marks it in the read. Where it holds an alias, the
    /// reader of the chain calls this once the chain gives an answer that stands. Not inside
    /// `get`, because the walk and the second reads of a query read through `get` too, and a mark
    /// there counted a name as asked the moment a first query reached it. Found by review.
    pub fn mark_asked(&self, key: &CacheKey<'_>, rtypes: &[RecordType], now: Instant) {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(entry) = shard.entry(key) {
            entry.mark(rtypes, now);
        }
    }

    /// Read one name for one type, and do what the read owes beside it, under one read lock of
    /// the shard of the name. It is the read of one link of an answer: `record`, then `get` of
    /// `rtype` and, where nothing answers that type, `get` of CNAME, with the claim of `claim` and
    /// the mark of `mark_asked` where `mode` asks for them. In the stale mode it reads as
    /// [`Cache::get_or_stale`] does, for `rtype` and then for CNAME, and counts nothing.
    ///
    /// The name is hashed once here, for the shard and for the counters of the sketch. The map of
    /// the shard hashes the key with its own hasher. The hash is not taken from the caller,
    /// because a hash of another cache would pick a wrong shard with no error.
    ///
    /// The one claim goes to a positive answer of `rtype` that the rule makes due, as
    /// [`Cache::claim`] gives it. The read holds the lock, so the entry it claims is the entry it
    /// read. The mark goes to the live entries of `rtype` and of CNAME at the name, as
    /// [`Cache::mark_asked`] gives it, where the answer stands: it is no failure, and its state is
    /// not the one the reader drops. An alias answers nothing yet, so it is not marked here, and
    /// the reader that follows the chain marks the name once the chain gives its answer.
    pub fn lookup(
        &self,
        key: &CacheKey<'_>,
        rtype: RecordType,
        mode: LookupMode,
        now: Instant,
    ) -> LookupResult {
        let hash = self.hash(key);
        // Before the lock, as `get_or_stale` reads them.
        let stale = match mode {
            LookupMode::Stale { wall } => Some((self.stale_limits(), wall)),
            LookupMode::Fresh | LookupMode::Claiming(_) | LookupMode::Asked(_) => None,
        };
        let shard = reading(&self.shards[self.index_of(hash)]);
        // Once per name, before either read, hit or miss, as `record` counts it. A stale read
        // counts nothing, because the fresh read of the same query counted the name.
        if stale.is_none() {
            shard.record(self.counted_from(hash, key));
        }
        let tick = self.tick(now);
        let Some(entry) = shard.entry(key) else {
            return LookupResult::Nothing;
        };
        if let Some((limits, wall)) = stale {
            let read = |rtype: RecordType| {
                let (cached, freshness) = entry.get_or_stale(rtype, now, limits.span(), tick)?;
                cached.stale_hit(freshness, limits, wall, now)
            };
            return match read(rtype) {
                Some(hit) => LookupResult::Answer {
                    hit,
                    claimed: false,
                },
                None => read(RecordType::CNAME).map_or(LookupResult::Nothing, LookupResult::Alias),
            };
        }
        let Some(cached) = entry.get(rtype, now, tick) else {
            return entry
                .get(RecordType::CNAME, now, tick)
                .map_or(LookupResult::Nothing, |alias| {
                    LookupResult::Alias(alias.fresh_hit(now))
                });
        };
        let hit = cached.fresh_hit(now);
        let (rule, client) = match mode {
            LookupMode::Claiming(rule) => (Some(rule), None),
            LookupMode::Asked(client) => (Some(client.prefetch), Some(client)),
            LookupMode::Fresh | LookupMode::Stale { .. } => (None, None),
        };
        let claimed = rule.is_some_and(|rule| cached.claim_due(rule, now));
        if let Some(client) = client
            && client.stands(&hit)
        {
            entry.mark(&[rtype, RecordType::CNAME], now);
        }
        LookupResult::Answer { hit, claimed }
    }

    /// What the cache holds under one type at one name, live or past its time to live, with the
    /// claim and whether a client asked for it in its life.
    ///
    /// It counts nothing and touches nothing: a look that counted would make every name look
    /// asked. It answers an entry past its time to live that the cache still holds, because the
    /// late counter reads one. It copies no record set, only the times and the target of an alias,
    /// because it runs on a miss. Found by review.
    pub fn peek(&self, key: &CacheKey<'_>, rtype: RecordType, now: Instant) -> Option<Peek> {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.entry_of(key, rtype).map(|entry| {
            let set = match &entry.value {
                Value::Positive(set) => Some(set),
                _ => None,
            };
            Peek {
                positive: set.is_some(),
                target: set.filter(|set| set.count() == 1).and_then(|set| {
                    match set.rdata().first() {
                        Some(dns_proto::RData::Cname(target)) => Some(target.clone().into_owned()),
                        _ => None,
                    }
                }),
                live: entry.is_live(now),
                stored: entry.ttl,
                expires_at: entry.expires_at,
                claimed: entry.claimed.load(Ordering::Relaxed),
                asked: entry.asked.load(Ordering::Relaxed),
            }
        })
    }

    /// The denial of the whole name, where the cache holds one that is live.
    ///
    /// Apart from [`Cache::get`], because a failure of one type can stand beside a denial of the
    /// name, and `get` answers with the failure. The reach of a denial (RFC 8020) asks whether the
    /// name exists at all, which only the denial says.
    ///
    /// A bare denial, with no SOA, is not given. Every caller asks about a name above the one a
    /// client asked, so a bare NXDOMAIN answers its own name alone, through [`Cache::get`], and
    /// the cache does not reuse it for a name below. One reply with no SOA then cannot deny a whole
    /// tree for the time the operator set. A
    /// walk can still meet a live denial above the name on its way down, and a proven span can
    /// still answer a name below: those come from a reply, not from this entry.
    pub fn denial(&self, key: &CacheKey<'_>, now: Instant) -> Option<Hit> {
        let shard = match self.shard_for(key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };

        shard.denial(key, now, self.tick(now)).map(|entry| Hit {
            value: entry.value.clone(),
            ttl: entry.remaining(now),
            validation: entry.validation,
            freshness: Freshness::Fresh,
            stored: entry.ttl,
            expires_at: entry.expires_at,
        })
    }

    /// Remove what `flush` asks for, in every generation and every class, and say how many names
    /// lost something and how many zones lost their spans.
    ///
    /// A name alone is one shard. `Below` and `All` take each shard's write lock in turn. Each name
    /// above the one flushed also loses its denial of the whole name and its DNAME, because either
    /// answers the flushed name from above. A flush is not an eviction, so the eviction counter
    /// does not move.
    ///
    /// The spans go too: the zones at the name and above it, and for `Below` the zones below it.
    pub fn flush(&self, flush: &tadoru_core::cached::Flush) -> Removed {
        // The spans go first. A query between the two steps then finds the old answer or asks
        // upstream. It never builds an answer from a span that this flush is about to drop.
        let spans = self.spans.flush(flush);
        Removed {
            answers: self.flush_names(flush),
            spans,
        }
    }

    /// The names part of [`Cache::flush`]: how many names lost something.
    fn flush_names(&self, flush: &tadoru_core::cached::Flush) -> usize {
        use tadoru_core::cached::Flush;
        let name = match flush {
            Flush::All => {
                return self
                    .shards
                    .iter()
                    .map(|shard| {
                        // The guard ends with this statement, and the names are dropped after it.
                        let cleared = writing(shard).clear();
                        cleared.len()
                    })
                    .sum();
            }
            Flush::Name(name) | Flush::Below(name) => name,
        };
        let mut flushed = match flush {
            Flush::Below(_) => self
                .shards
                .iter()
                .map(|shard| writing(shard).flush_where(|key| key.name.is_subdomain_of(name)))
                .sum(),
            _ => writing(self.shard_for_name(name)).flush_where(|key| key.name == *name),
        };
        let mut above = name.parent().map(Name::into_owned);
        while let Some(owner) = above {
            flushed += writing(self.shard_for_name(&owner)).trim_above(&owner);
            above = owner.parent().map(Name::into_owned);
        }
        flushed
    }

    /// [`Cache::survey_within`] of the shared part of `generation` alone, which no stub and no
    /// forward shares: a name of their parts counts as older.
    pub fn survey(
        &self,
        name: &Name<'_>,
        generation: Generation,
        now: Instant,
        below: Option<&mut tadoru_core::cached::BelowNames>,
    ) -> tadoru_core::cached::Answers {
        let shared = Partition::from(generation);
        let shown = Shown::new(std::slice::from_ref(&shared));
        self.survey_within(name, &shared, &shown, now, below)
    }

    /// What the cache holds at `name` in `part`, the part of the route of the name, in the class
    /// IN, with each name below it counted into `below` where the caller passes one.
    /// A denial above is read in `part` too, and for the
    /// part of a stub or a forward no higher than its apex or its suffix, because the names above
    /// go to another route.
    ///
    /// The names below and the totals read every part of `shown`: the shared part, and the part of
    /// each stub and each forward at its trust epoch.
    /// The totals count each owner name once: `names`
    /// where a part of `shown` holds it, and `older` where another part holds it, an older
    /// generation or an older trust epoch of a stub or a forward. The bytes are those of the whole
    /// cache.
    ///
    /// It touches nothing, so a browse does not make a name look used. The names below take each
    /// shard's read lock in turn, because the shard of a name comes from a hash and the names below
    /// one name are spread over all of them.
    pub fn survey_within(
        &self,
        name: &Name<'_>,
        part: &Partition<'_>,
        shown: &Shown,
        now: Instant,
        mut below: Option<&mut tadoru_core::cached::BelowNames>,
    ) -> tadoru_core::cached::Answers {
        let stale = self.stale_limits();
        let window = stale.span();
        let mut answers = tadoru_core::cached::Answers::default();
        (answers.entries, answers.does_not_exist) = self.entries_within(name, part, now);
        // The names above the apex of a stub, or the suffix of a forward, go to another route.
        let mut above = match part.route.top() {
            Some(top) if top == name => None,
            _ => name.parent().map(Name::into_owned),
        };
        while let Some(owner) = above {
            let key = CacheKey::within(owner, Class::IN, part);
            if reading(self.shard_for(&key))
                .entry(&key)
                .is_some_and(|entry| entry.denies(now))
            {
                answers.denied_by = Some(key.name);
                break;
            }
            above = match part.route.top() {
                Some(top) if *top == key.name => None,
                _ => key.name.parent().map(Name::into_owned),
            };
        }
        for shard in &self.shards {
            let shard = reading(shard);
            if let Some(below) = below.as_deref_mut() {
                shard.count_below(name, shown, now, window, below);
            }
            let (current, older) = shard.generations(shown);
            answers.totals.names += current;
            answers.totals.older += older;
            answers.totals.bytes += shard.accounted_bytes();
        }
        answers
    }

    /// Keep the spans of one proof that held.
    ///
    /// `now` is when the proof arrived, and `wall` is the time its signatures were judged against,
    /// in seconds since 1970. The operator's `maximum` bounds each span, as it bounds an answer.
    /// The operator's `minimum` does not, because it cannot lift a span past its signatures.
    pub fn fill_spans(&self, generation: Generation, fill: &Fill<'_>, now: Instant, wall: u32) {
        let maximum = self.limits().maximum;
        let clocks = spans::Clocks {
            now,
            wall,
            tick: self.tick(now),
        };
        self.spans.fill(generation, fill, maximum, clocks);
    }

    /// Run `read` over the live spans of the zone at `apex`, proven on `via` under `generation`.
    /// `None` where the store holds no such zone.
    pub fn read_spans<R>(
        &self,
        apex: &Name<'static>,
        via: &tadoru_core::Via<'_>,
        generation: Generation,
        now: Instant,
        wall: u32,
        read: impl FnOnce(ZoneSpans<'_>) -> R,
    ) -> Option<R> {
        let clocks = spans::Clocks {
            now,
            wall,
            tick: self.tick(now),
        };
        self.spans.read(apex, via, generation, clocks, read)
    }

    /// A generation above `after` that this cache gave nobody before: one more than the higher of
    /// `after` and the last one it gave. Two policies that move the generation of one policy over
    /// this cache, such as two services built from one, then never share one, and neither reads
    /// what the other stored. Review found both given the generation after `after`.
    pub fn next_generation(&self, after: Generation) -> Generation {
        let mut issued = self.issued.load(Ordering::Relaxed);
        loop {
            let next = issued.max(after.value()).wrapping_add(1);
            match self.issued.compare_exchange_weak(
                issued,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Generation::new(next),
                Err(now) => issued = now,
            }
        }
    }

    /// A trust epoch above `after` that this cache gave nobody before: one more than the higher of
    /// `after` and the last one it gave. A stub or a validating forward with a new chain store
    /// takes its next epoch here, so two policies that move the epoch of one route over this cache,
    /// such as two services built from one, never share one, and neither reads what the other
    /// proved. Review found both given the epoch after `after`.
    ///
    /// `None` where no such epoch is left, past `u64::MAX`: the count neither stops nor goes round,
    /// because either would give one epoch twice. The caller then builds its policy under a
    /// generation that the cache gives anew, where every part is new.
    pub fn next_epoch(&self, after: u64) -> Option<u64> {
        let mut issued = self.epochs.load(Ordering::Relaxed);
        loop {
            let next = issued.max(after).checked_add(1)?;
            match self.epochs.compare_exchange_weak(
                issued,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(next),
                Err(now) => issued = now,
            }
        }
    }

    /// Drop the spans of every generation other than `current`, and answer how many zones went.
    /// A reload that moves the generation calls it, because nothing reads those zones again.
    pub fn retire_spans(&self, current: Generation) -> usize {
        self.spans.retire(current)
    }

    /// Drop every zone of the span store. A reload that turns `aggressive_nsec` off calls it,
    /// because that setting moves no generation.
    pub fn clear_spans(&self) {
        self.spans.flush(&tadoru_core::cached::Flush::All);
    }

    /// How many zones the span store holds, of every generation.
    pub fn span_zones(&self) -> usize {
        self.spans.zones()
    }

    /// How much the span store holds: the zones of `current`, the zones of the older generations,
    /// and the bytes of both.
    pub fn span_totals(&self, current: Generation) -> tadoru_core::cached::SpanTotals {
        self.span_totals_within(&Shown::new(&[Partition::from(current)]))
    }

    /// The entries at `name` in `part`, in the class IN, each marked with the stub of the part, and
    /// the denial of the whole name there. One shard is read.
    pub fn entries_within(
        &self,
        name: &Name<'_>,
        part: &Partition<'_>,
        now: Instant,
    ) -> (
        Vec<tadoru_core::cached::Entry>,
        Option<tadoru_core::cached::NameDenied>,
    ) {
        let key = CacheKey::within(name.clone().into_owned(), Class::IN, part);
        let Some(entry) = reading(self.shard_for(&key))
            .entry(&key)
            .map(|entry| entry.surveyed(now, self.stale_limits()))
        else {
            return (Vec::new(), None);
        };
        let (mut entries, denied) = entry;
        for entry in &mut entries {
            entry.stub = part.route.stub().map(|apex| apex.clone().into_owned());
            entry.forward = part
                .route
                .forward()
                .map(|suffix| suffix.clone().into_owned());
        }
        (entries, denied)
    }

    /// [`Cache::span_totals`] by the parts of `shown`: a zone of the walk of a stub counts as
    /// current only at the trust epoch of the part of that stub, and as older at another epoch.
    pub fn span_totals_within(&self, shown: &Shown) -> tadoru_core::cached::SpanTotals {
        self.spans.totals(shown)
    }

    /// Bytes the span store accounts for, apart from [`Cache::accounted_bytes`].
    pub fn span_bytes(&self) -> usize {
        self.spans.accounted_bytes()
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
    fn shard_for(&self, key: &CacheKey<'_>) -> &RwLock<Shard> {
        &self.shards[self.shard_index(key)]
    }

    /// What admission would weigh for `set`, as [`Cache::insert`] would hand it to its shard.
    #[cfg(test)]
    fn pricing(&self, generation: Generation, set: &RecordSet) -> shard::Pricing {
        let key = CacheKey::new(set.name().clone(), set.class(), generation);
        let shard = match self.shard_for(&key).read() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        shard.pricing(&key, set)
    }

    fn shard_index(&self, key: &CacheKey<'_>) -> usize {
        self.index_of(self.hash(key))
    }

    /// The shard of a name of this hash. The count is a power of two, so the mask is the modulo.
    fn index_of(&self, hash: u64) -> usize {
        (hash as usize) & (self.shards.len() - 1)
    }

    /// The shard every key of `name` lives in, whatever its class and generation.
    fn shard_for_name(&self, name: &Name<'_>) -> &RwLock<Shard> {
        let hash = self.hasher.hash_one(name);
        &self.shards[(hash as usize) & (self.shards.len() - 1)]
    }

    /// The one hash of a key, used to choose its shard and to find its counters
    /// in that shard's sketch.
    ///
    /// The **name** and nothing else, for the same reason the shard is chosen
    /// by the name: every type at a name is written together.
    fn hash(&self, key: &CacheKey<'_>) -> u64 {
        self.hasher.hash_one(&key.name)
    }

    /// The same hash, with the class and the generation folded in.
    ///
    /// The counting table has to tell generations apart even though the shard
    /// does not. Sharing a count between them means a lookup under the new
    /// generation raises the old entry's count as well, the two are then always
    /// equal, and a rule that admits only on a strictly higher count can never
    /// replace the obsolete entry with the current one. Found by review.
    ///
    /// Mixed rather than hashed again, because the name is the long part and it
    /// has already been hashed.
    fn counted(&self, key: &CacheKey<'_>) -> u64 {
        self.counted_from(self.hash(key), key)
    }

    /// [`Cache::counted`], from the hash of the name that the caller already has.
    fn counted_from(&self, hash: u64, key: &CacheKey<'_>) -> u64 {
        // The route of a stub or a forward is folded in too, so the count of a private answer does
        // not raise the count of the public one of the same name.
        let stub = match &key.route {
            PartRoute::Shared => 0,
            route => self
                .hasher
                .hash_one((route, key.epoch))
                .wrapping_mul(0xC2B2_AE3D_27D4_EB4F),
        };
        hash ^ key.generation.value().wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ u64::from(key.class.value()).wrapping_mul(0xFF51_AFD7_ED55_8CCD)
            ^ stub
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::snapshot;
    use dns_proto::{Class, Name, RData, Record};
    use std::net::Ipv4Addr;
    use tadoru_core::{Denial, Generation, NegativeAnswer};

    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    /// A server picks the shard of a name with a hasher seeded at random for each cache, so nobody
    /// can compute a list of names that all land in one shard and turn the cache back into one
    /// lock. The tests of this crate build with a fixed seed, so this one reads the hasher of a
    /// server itself: two of them hash at least one of eight names apart. Seeded, all eight agree
    /// about once in 2^512 runs.
    #[test]
    fn the_shard_hash_is_seeded() {
        let (one, two) = (SeededHasher::default(), SeededHasher::default());
        let names: Vec<Name<'static>> = (0..8).map(|n| name(&host(n))).collect();
        assert!(
            names
                .iter()
                .any(|name| one.hash_one(name) != two.hash_one(name)),
            "two caches of a server pick the same shards"
        );
    }

    fn key(wire: &[u8]) -> CacheKey<'static> {
        CacheKey::new(name(wire), Class::IN, Generation::INITIAL)
    }

    /// The wall clock a stale read judges a signature against, which no test needs to move.
    const WALL: u32 = 1_790_000_000;

    /// What a write stores beside its value in these tests: no DNSSEC state.
    fn stored(ttl: Ttl, expires_at: Instant, tick: u64) -> Stored {
        Stored {
            ttl,
            expires_at,
            tick,
            validation: Validation::Unchecked,
        }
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
        Cache::with_shards(
            1,
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        )
    }

    /// `set` with one signature over it, which the cache does not check: a signature of 64 zero
    /// bytes by a zone that does not exist.
    fn signed(set: RecordSet) -> RecordSet {
        let rrsig = dns_proto::Rrsig::new(
            set.rtype(),
            dns_proto::Algorithm::ED25519,
            2,
            set.ttl().seconds(),
            2_000_000_000,
            1_000_000_000,
            7,
            set.name().clone(),
            vec![0; 64],
        );
        let record = Record::new(
            set.name().clone(),
            set.class(),
            set.ttl(),
            RData::Rrsig(rrsig),
        );
        set.with_signatures(vec![record]).unwrap()
    }

    /// The spans live inside the cache: a fill is read back, a flush of everything reaches them, a
    /// reload keeps them, and a retire drops the old generation.
    /// Each generation that the cache gives is above the one asked after and above every one it
    /// gave, so two moves from one generation get two.
    #[test]
    fn each_generation_given_is_new() {
        let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        let five = Generation::new(5);
        assert_eq!(cache.next_generation(five), Generation::new(6));
        assert_eq!(cache.next_generation(five), Generation::new(7));
        assert_eq!(
            cache.next_generation(Generation::new(10)),
            Generation::new(11)
        );
        assert_eq!(cache.next_generation(five), Generation::new(12));
    }

    /// Each trust epoch that the cache gives is above the one asked after and above every one it
    /// gave, so two moves from one epoch get two. Past the last epoch the cache gives none, and
    /// never one of before.
    #[test]
    fn each_epoch_given_is_new_and_none_past_the_last() {
        let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        assert_eq!(cache.next_epoch(0), Some(1));
        assert_eq!(cache.next_epoch(0), Some(2));
        assert_eq!(cache.next_epoch(9), Some(10));
        assert_eq!(cache.next_epoch(4), Some(11));
        assert_eq!(cache.next_epoch(u64::MAX - 1), Some(u64::MAX));
        assert_eq!(cache.next_epoch(0), None);
        assert_eq!(cache.next_epoch(5), None);
        let other = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        assert_eq!(other.next_epoch(u64::MAX), None);
    }

    /// The span totals classify each zone by the parts shown: a zone of the walk of a stub at the
    /// trust epoch of its part is current, and one of an older epoch is older, though the
    /// generation is the same. Review found the epoch left out.
    #[test]
    fn the_span_totals_follow_the_epoch_of_a_stub() {
        let cache = cache();
        let apex = name(b"\x07example\x00");
        let rdata = RData::Nsec(dns_proto::Nsec {
            next_domain_name: name(b"\x01d\x07example\x00"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        });
        let record = Record::new(
            name(b"\x01b\x07example\x00"),
            Class::IN,
            Ttl::new(3600).unwrap(),
            rdata,
        );
        let set = signed(RecordSet::new(vec![record]).unwrap());
        let now = Instant::now();
        for epoch in [1, 2] {
            let fill = Fill {
                apex: &apex,
                via: &tadoru_core::Via::Stub(apex.clone(), epoch),
                sets: std::slice::from_ref(&set),
                soa: None,
                ttl: Ttl::new(3600).unwrap(),
            };
            cache.fill_spans(Generation::INITIAL, &fill, now, 1_790_000_000);
        }
        let shown = Shown::new(&[
            Partition::from(Generation::INITIAL),
            Partition::in_stub(Generation::INITIAL, apex.clone()).at_epoch(2),
        ]);
        let totals = cache.span_totals_within(&shown);
        assert_eq!((totals.zones, totals.older), (1, 1), "{totals:?}");
    }

    #[test]
    fn the_cache_holds_the_spans_beside_the_answers() {
        let cache = cache();
        let apex = name(b"\x07example\x00");
        let rdata = RData::Nsec(dns_proto::Nsec {
            next_domain_name: name(b"\x01d\x07example\x00"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        });
        let record = Record::new(
            name(b"\x01b\x07example\x00"),
            Class::IN,
            Ttl::new(3600).unwrap(),
            rdata,
        );
        let set = signed(RecordSet::new(vec![record]).unwrap());
        let fill = Fill {
            apex: &apex,
            via: &tadoru_core::Via::Upstream,
            sets: std::slice::from_ref(&set),
            soa: None,
            ttl: Ttl::new(3600).unwrap(),
        };
        let now = Instant::now();
        let found = |cache: &Cache, generation: Generation| {
            cache
                .read_spans(
                    &apex,
                    &tadoru_core::Via::Upstream,
                    generation,
                    now,
                    WALL,
                    |zone| {
                        zone.nsec_at_or_before(&name(b"\x01c\x07example\x00"))
                            .is_some()
                    },
                )
                .unwrap_or(false)
        };
        cache.fill_spans(Generation::INITIAL, &fill, now, WALL);
        assert!(found(&cache, Generation::INITIAL));
        assert!(cache.span_bytes() > 0);
        let totals = cache.span_totals(Generation::INITIAL);
        assert_eq!((totals.zones, totals.older), (1, 0));
        assert_eq!(
            totals.bytes,
            cache.span_bytes(),
            "the sum and the account agree"
        );
        let later = Generation::new(Generation::INITIAL.value() + 1);
        let totals = cache.span_totals(later);
        assert_eq!(
            (totals.zones, totals.older),
            (0, 1),
            "a zone of an older generation"
        );
        cache.reload(
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES / 2,
        );
        assert!(
            found(&cache, Generation::INITIAL),
            "a reload keeps the spans"
        );
        let flushed = cache.flush(&tadoru_core::cached::Flush::All);
        assert_eq!(
            (flushed.answers, flushed.spans),
            (0, 1),
            "a flush counts the zone"
        );
        assert_eq!(cache.span_zones(), 0);

        cache.fill_spans(Generation::INITIAL, &fill, now, WALL);
        assert_eq!(
            cache.retire_spans(Generation::new(Generation::INITIAL.value() + 1)),
            1
        );
        assert_eq!((cache.span_zones(), cache.span_bytes()), (0, 0));
    }

    /// The stale window of a Secure set ends at its earliest signature. Inside the window, the
    /// stale answer TTL is capped by the seconds left, and past the signature nothing is served.
    /// An unsigned entry keeps the window it had.
    #[test]
    fn a_stale_secure_set_ends_at_its_signature() {
        let now = Instant::now();
        let cache = Cache::with_shards(
            1,
            TtlLimits::default(),
            StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
            Cache::DEFAULT_BYTES,
        );
        let ends = WALL + 20;
        let rrsig = dns_proto::Rrsig::new(
            RecordType::A,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            ends,
            WALL - 3_600,
            7,
            name(EXAMPLE),
            vec![0; 64],
        );
        let set = addresses(EXAMPLE, 10, 1);
        let signature = Record::new(
            name(EXAMPLE),
            Class::IN,
            Ttl::new(10).unwrap(),
            RData::Rrsig(rrsig),
        );
        let signed = set.with_signatures(vec![signature]).unwrap();
        let secure = Validation::Secure.kept().unwrap();
        assert!(cache.insert(Generation::INITIAL, signed, secure, now));

        let stale = now + Duration::from_secs(15);
        let hit = cache
            .get_or_stale(&key(EXAMPLE), RecordType::A, stale, WALL)
            .expect("inside the window and inside the signature");
        assert_eq!(hit.freshness, Freshness::Stale);
        assert_eq!(hit.ttl, Ttl::new(20).unwrap(), "the seconds left, not 30");
        assert!(
            cache
                .get_or_stale(&key(EXAMPLE), RecordType::A, stale, ends)
                .is_none(),
            "at the expiration"
        );
        assert!(
            cache
                .get_or_stale(&key(EXAMPLE), RecordType::A, stale, ends + 60)
                .is_none(),
            "past it"
        );

        let other = b"\x04mail\x07example\x03com\x00";
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(other, 10, 1),
            Kept::UNCHECKED,
            now
        ));
        let hit = cache
            .get_or_stale(&key(other), RecordType::A, stale, ends + 60)
            .expect("an unsigned entry keeps its window");
        assert_eq!(hit.ttl, Ttl::new(30).unwrap());

        // A Secure entry with no signature to read is not served stale: the signature that covers a
        // CNAME a DNAME made is on the DNAME, in another entry.
        let made = b"\x04made\x07example\x03com\x00";
        let synthesized = Validation::Secure.kept().unwrap().with_synthesized(true);
        assert!(cache.insert(Generation::INITIAL, alias(made, 10), synthesized, now));
        assert!(
            cache.get(&key(made), RecordType::CNAME, now).is_some(),
            "fresh"
        );
        assert!(
            cache
                .get_or_stale(&key(made), RecordType::CNAME, stale, WALL)
                .is_none(),
            "and never stale"
        );
    }

    /// The snapshot at version 2 holds a Secure and an Insecure entry, with the reason of the
    /// second. It leaves out a Bogus one, an Indeterminate one, and one that a negative trust
    /// anchor let through. The load drops a Secure set whose
    /// signature ended and caps the rest by what is left of it.
    #[test]
    fn the_snapshot_holds_the_states_a_load_can_keep() {
        use tadoru_core::{Fault, Undecided, Unsigned};
        let now = Instant::now();
        let cache = cache();
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let signed = |owner: &[u8], ends: u32| {
            let set = addresses(owner, 300, 1);
            let rrsig = dns_proto::Rrsig::new(
                RecordType::A,
                dns_proto::Algorithm::ED25519,
                2,
                300,
                ends,
                wall - 3_600,
                7,
                name(owner),
                vec![0; 64],
            );
            let record = Record::new(
                name(owner),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Rrsig(rrsig),
            );
            set.with_signatures(vec![record]).unwrap()
        };
        let long = b"\x04long\x07example\x03com\x00";
        let short = b"\x05short\x07example\x03com\x00";
        let ended = b"\x05ended\x07example\x03com\x00";
        let secure = Validation::Secure.kept().unwrap();
        assert!(cache.insert(Generation::INITIAL, signed(long, wall + 3_600), secure, now));
        assert!(cache.insert(Generation::INITIAL, signed(short, wall + 60), secure, now));
        assert!(cache.insert(Generation::INITIAL, signed(ended, wall + 1), secure, now));
        let insecure = Validation::Insecure(Unsigned::OptOut).kept().unwrap();
        let unsigned = b"\x08unsigned\x07example\x03com\x00";
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(unsigned, 300, 1),
            insecure,
            now
        ));
        let undecided = Validation::Indeterminate(Undecided::Clock).kept().unwrap();
        let waiting = b"\x07waiting\x07example\x03com\x00";
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(waiting, 300, 1),
            undecided,
            now
        ));
        let operator = Validation::Insecure(Unsigned::Operator).kept().unwrap();
        let excepted = b"\x08excepted\x07example\x03com\x00";
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(excepted, 300, 1),
            operator,
            now
        ));
        let question = dns_proto::Question {
            name: name(EXAMPLE),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let bad = BadAnswer {
            rcode: dns_proto::Rcode::NOERROR,
            answers: Vec::new(),
            authorities: Vec::new(),
        };
        assert!(cache.fail_bogus(
            Generation::INITIAL,
            &question,
            bad,
            Fault::Signature,
            Ttl::new(60).unwrap(),
            now
        ));

        let bytes = cache.write_snapshot(
            Generation::INITIAL,
            &[],
            b"an identity".to_vec(),
            Vec::new(),
            None,
        );
        let read = snapshot::decode(&bytes).expect("the file this build wrote");
        assert_eq!(
            read.blocks.len(),
            4,
            "the two Secure, the Insecure and one more"
        );
        let held = |wire: &[u8]| {
            read.blocks
                .iter()
                .find(|block| block.name == name(wire))
                .map(|block| block.values[0].validation)
        };
        assert_eq!(held(long), Some(Validation::Secure));
        assert_eq!(held(unsigned), Some(Validation::Insecure(Unsigned::OptOut)));
        assert_eq!(held(waiting), None, "an Indeterminate entry stays out");
        assert_eq!(
            held(excepted),
            None,
            "an entry an NTA let through stays out"
        );
        assert_eq!(held(EXAMPLE), None, "and so does a Bogus one");

        // The load: the signature that ended drops its entry, and the one ending in a minute caps
        // the TTL of its own.
        let fresh = Cache::with_shards(
            1,
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        std::thread::sleep(std::time::Duration::from_secs(2));
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .expect("a file this build wrote");
        assert!(restored.expired >= 1, "{restored:?}");
        let at = Instant::now();
        assert!(fresh.get(&key(ended), RecordType::A, at).is_none());
        let capped = fresh.get(&key(short), RecordType::A, at).expect("short");
        assert!(capped.stored.seconds() <= 60, "{:?}", capped.stored);
        let whole = fresh.get(&key(long), RecordType::A, at).expect("long");
        assert_eq!(whole.validation, Validation::Secure);
    }

    /// A Bogus answer is held whole as the failure of its question, with the state of its fault
    /// and the bounds of a failure. A later answer of the type replaces it, as it replaces any
    /// failure.
    #[test]
    fn a_bogus_answer_is_held_as_a_failure() {
        let now = Instant::now();
        let cache = cache();
        let question = dns_proto::Question {
            name: name(EXAMPLE),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let bad = BadAnswer {
            rcode: dns_proto::Rcode::NOERROR,
            answers: addresses(EXAMPLE, 300, 1).to_records(Ttl::new(300).unwrap()),
            authorities: Vec::new(),
        };
        let week = Ttl::new(7 * 86_400).unwrap();
        assert!(cache.fail_bogus(
            Generation::INITIAL,
            &question,
            bad.clone(),
            Fault::Signature,
            week,
            now
        ));
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).unwrap();
        assert_eq!(hit.validation, Validation::Bogus(Fault::Signature));
        assert_eq!(hit.value, Value::Bogus(Box::new(bad)));
        assert_eq!(hit.stored, Cache::MAX_FAILURE, "the bounds of a failure");

        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now
        ));
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).unwrap();
        assert!(
            matches!(hit.value, Value::Positive(_)),
            "the answer replaced it"
        );
    }

    /// A write keeps its state. A Secure set with no signatures is refused, unless it is a CNAME a
    /// DNAME made. The lifetime the chase allows caps the TTL after the clamp, so an operator's
    /// minimum never lifts a set past its signatures, and an Indeterminate set lives 30 seconds.
    #[test]
    fn a_write_keeps_its_state_and_its_lifetime() {
        let now = Instant::now();
        let cache = Cache::with_shards(
            1,
            TtlLimits {
                minimum: Ttl::new(600).unwrap(),
                maximum: Ttl::new(86_400).unwrap(),
                ..TtlLimits::default()
            },
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        let secure = Validation::Secure.kept().unwrap();
        assert!(
            !cache.insert(Generation::INITIAL, addresses(EXAMPLE, 300, 1), secure, now),
            "a Secure set with no signatures"
        );
        let capped = secure.with_ttl(Ttl::new(120).unwrap());
        assert!(cache.insert(
            Generation::INITIAL,
            signed(addresses(EXAMPLE, 300, 1)),
            capped,
            now
        ));
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).unwrap();
        assert_eq!(hit.validation, Validation::Secure);
        assert_eq!(
            hit.stored,
            Ttl::new(120).unwrap(),
            "the cap beats the minimum of 600"
        );

        let www = b"\x03www\x07example\x03com\x00";
        let synthesized = secure.with_synthesized(true);
        assert!(
            !cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 2),
                synthesized,
                now
            ),
            "only a CNAME can be one a DNAME made"
        );
        assert!(cache.insert(Generation::INITIAL, alias(www, 300), synthesized, now));

        let mail = b"\x04mail\x07example\x03com\x00";
        let undecided = Validation::Indeterminate(tadoru_core::Undecided::Clock)
            .kept()
            .unwrap();
        assert!(cache.insert(Generation::INITIAL, addresses(mail, 300, 1), undecided, now));
        let hit = cache.get(&key(mail), RecordType::A, now).unwrap();
        assert_eq!(
            hit.stored,
            Ttl::new(30).unwrap(),
            "30 seconds at most, after the minimum"
        );
        assert!(
            Validation::Bogus(tadoru_core::Fault::Signature)
                .kept()
                .is_none(),
            "no ordinary write stores Bogus"
        );
    }

    /// New limits apply to what arrives after them, and what is already stored
    /// keeps the TTL it was stored with.
    ///
    /// The second half is the rule worth pinning. A bound is a statement about
    /// answers as they arrive, and rewriting the expiry of what is already held
    /// would enforce a number that was not in force when the answer came.
    #[test]
    fn reloading_the_limits_bounds_what_arrives_next() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 3600, 1),
            Kept::UNCHECKED,
            now,
        );
        let before = cache
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("it was stored");

        cache.reload(
            TtlLimits {
                minimum: Ttl::ZERO,
                maximum: Ttl::new(60).unwrap(),
                ..TtlLimits::default()
            },
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );

        assert_eq!(
            cache
                .get(&key(EXAMPLE), RecordType::A, now)
                .expect("it is still there")
                .ttl,
            before.ttl,
            "a new ceiling rewrote an entry that was already stored"
        );

        // What arrives now is bounded by the new ceiling.
        let other = host(1);
        cache.insert(
            Generation::INITIAL,
            addresses(&other, 3600, 1),
            Kept::UNCHECKED,
            now,
        );
        assert_eq!(
            cache
                .get(&key(&other), RecordType::A, now)
                .expect("it was stored")
                .ttl,
            Ttl::new(60).unwrap()
        );
    }

    /// A smaller budget evicts now rather than at the next insert.
    ///
    /// An operator who lowers the cache size does it because the machine is
    /// short of memory, so holding the old bytes until something else arrives is
    /// the opposite of what they asked for.
    #[test]
    fn reloading_a_smaller_budget_evicts_at_once() {
        const ROOMY: usize = 256 * 1024;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, ROOMY);
        let now = Instant::now();

        // Through the admission check, because a name is stored only after it
        // has been asked for. Inserting without asking stores nothing, and the
        // test would then prove that an empty cache fits in any budget.
        for n in 0..2_000 {
            miss_then_insert(&cache, addresses(&host(n), 3600, 4), now);
        }
        const HALVED: usize = ROOMY / 2;
        let filled = cache.accounted_bytes();
        assert!(
            filled > HALVED,
            "the cache holds {filled} bytes, which is already inside the smaller \
             budget, so this test would prove nothing"
        );
        let held = cache.len();

        cache.reload(TtlLimits::default(), StaleLimits::OFF, HALVED);

        assert!(
            cache.accounted_bytes() <= HALVED,
            "{} bytes after a budget of {HALVED}",
            cache.accounted_bytes()
        );
        assert!(cache.len() < held, "nothing was evicted");
        assert!(
            !cache.is_empty(),
            "it emptied the cache instead of trimming it"
        );
    }

    /// A budget below what the shard's own tables cost empties it, rather than
    /// leaving it over a bound it was just given.
    ///
    /// The counting table and the map's buckets are counted, and they were
    /// bought for the old budget. Dropping every entry is what makes the new
    /// bound true, and handing the tables back is what gives the shard room to
    /// refill into.
    #[test]
    fn a_budget_below_what_the_tables_cost_empties_the_shard() {
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, 4 * 1024 * 1024);
        let now = Instant::now();
        for n in 0..20_000 {
            miss_then_insert(&cache, addresses(&host(n), 3600, 4), now);
        }
        assert!(cache.accounted_bytes() > Cache::MIN_SHARD_BYTES);

        cache.reload(
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::MIN_SHARD_BYTES,
        );
        assert!(
            cache.accounted_bytes() <= Cache::MIN_SHARD_BYTES,
            "{} bytes after a budget of {}",
            cache.accounted_bytes(),
            Cache::MIN_SHARD_BYTES
        );
        assert!(
            cache.is_empty(),
            "the tables alone cost more than the new budget, so nothing can stay: \
             {} entries",
            cache.len()
        );

        // And it works afterwards, which is the point of handing the tables
        // back rather than sitting over the bound.
        let fresh = host(999_999);
        miss_then_insert(&cache, addresses(&fresh, 300, 1), now);
        assert!(
            cache.get(&key(&fresh), RecordType::A, now).is_some(),
            "the shard cannot hold anything after the shrink"
        );
    }

    /// The pair is one word, so an insert cannot read a new floor with an old ceiling, and the
    /// limit of a bare denial rides beside it in an `AtomicU32`.
    #[test]
    fn the_limits_survive_the_trip_through_one_word() {
        for limits in [
            TtlLimits::default(),
            TtlLimits {
                minimum: Ttl::new(30).unwrap(),
                maximum: Ttl::new(86_400).unwrap(),
                denial_without_soa: Ttl::new(300).unwrap(),
            },
            TtlLimits {
                minimum: Ttl::ZERO,
                // The largest a TTL can be: the top bit must be zero, because
                // the wire treats it as signed (RFC 2181 section 8).
                maximum: Ttl::new(Ttl::MAX).unwrap(),
                denial_without_soa: Ttl::ZERO,
            },
        ] {
            assert_eq!(
                TtlLimits::from_bits(limits.to_bits(), limits.denial_without_soa),
                limits
            );
        }
    }

    const EXAMPLE: &[u8] = b"\x07example\x03com\x00";

    /// A distinct name, so a test can fill a shard with them.
    fn host(n: usize) -> Vec<u8> {
        let label = format!("host-{n}-padded-out-so-a-name-costs-something");
        let mut wire = vec![u8::try_from(label.len()).unwrap_or(u8::MAX)];
        wire.extend_from_slice(label.as_bytes());
        wire.extend_from_slice(b"\x07example\x03com\x00");
        wire
    }

    /// Types a test can pile onto one name. Each set below is the same size,
    /// so what refuses one of them is the total rather than the set.
    const FILLERS: &[RecordType] = &[
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::MX,
        RecordType::PTR,
    ];

    /// A set of `rtype` at `wire`, sized so that a few of them exceed the
    /// largest a name may be and one of them does not.
    fn filler(wire: &[u8], rtype: RecordType) -> RecordSet {
        const COUNT: u16 = 8;
        let records = (0..COUNT)
            .map(|n| {
                let target = name(&host(usize::from(n) + 200));
                let rdata = match rtype {
                    RecordType::AAAA => {
                        RData::Aaaa(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
                    }
                    RecordType::NS => RData::Ns(target),
                    RecordType::MX => RData::Mx {
                        preference: n,
                        exchange: target,
                    },
                    RecordType::PTR => RData::Ptr(target),
                    _ => RData::A(Ipv4Addr::new(192, 0, 2, u8::try_from(n).unwrap_or(0))),
                };
                Record::new(name(wire), Class::IN, Ttl::new(300).unwrap(), rdata)
            })
            .collect();
        RecordSet::new(records).expect("a filler set")
    }

    /// What a query does: tell the cache the name was wanted, then look. The
    /// two are separate calls because a name is wanted once however many
    /// lookups the answer takes, which `Cache::record` explains.
    fn ask(cache: &Cache, key: &CacheKey<'_>, rtype: RecordType, now: Instant) -> Option<Hit> {
        cache.record(key);
        cache.get(key, rtype, now)
    }

    /// Ask for a name, then store it, which is the order a real query takes:
    /// the lookup misses, the forwarder answers, the answer is cached.
    ///
    /// The order matters to admission. A name that was never asked for has no
    /// count, and a cache under pressure keeps what has been asked for.
    fn miss_then_insert(cache: &Cache, set: RecordSet, at: Instant) -> bool {
        let key = CacheKey::new(set.name().clone(), set.class(), Generation::INITIAL);
        let _ = ask(cache, &key, set.rtype(), at);
        cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, at)
    }

    /// A shard costs something before it holds anything, so a budget below that
    /// cost cannot be met. The floor is what keeps an empty cache inside its
    /// own bound, and what leaves room for a name to be stored at all: no name
    /// may exceed a sixteenth of a shard, so a shard smaller than sixteen
    /// entries refuses everything while its own arithmetic looks correct.
    #[test]
    fn a_budget_below_what_a_shard_costs_is_raised_to_it() {
        let tiny = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, 1);
        assert!(
            tiny.accounted_bytes() <= Cache::MIN_SHARD_BYTES,
            "an empty cache already holds {} bytes",
            tiny.accounted_bytes()
        );

        // And the floor leaves room for an ordinary name. This is the half the
        // arithmetic above does not cover: a floor of a few kilobytes passes it
        // and then refuses every name that arrives.
        let now = Instant::now();
        assert!(
            tiny.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 2),
                Kept::UNCHECKED,
                now
            ),
            "the smallest shard cannot hold one ordinary name"
        );
        assert!(tiny.get(&key(EXAMPLE), RecordType::A, now).is_some());

        // The floor is per shard, so more shards cost more.
        let wide = Cache::with_shards(8, TtlLimits::default(), StaleLimits::OFF, 1);
        assert!(wide.accounted_bytes() <= 8 * Cache::MIN_SHARD_BYTES);
    }

    /// The bound is the point of the whole design. A flood of names that will
    /// never be asked for again must cost a fixed amount of memory, not all of
    /// it.
    #[test]
    fn the_accounted_bytes_stay_inside_the_budget() {
        const BUDGET: usize = 32 * 1024;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();

        for n in 0..4_000 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 300, 4), now);
            assert!(
                cache.accounted_bytes() <= BUDGET,
                "{} bytes at name {n}, over a budget of {BUDGET}",
                cache.accounted_bytes()
            );
        }

        assert!(!cache.is_empty(), "the cache ended up holding nothing");
        assert!(
            cache.len() < 4_000,
            "nothing was dropped, so nothing was bounded"
        );
    }

    /// The bound holds with a stale window on, where expired sets stay in the
    /// shard and count. And a name over its limit sheds what it keeps for the
    /// window before it is forgotten whole. Both found by review.
    #[test]
    fn the_budget_holds_with_a_stale_window_on() {
        const BUDGET: usize = 32 * 1024;
        let on = StaleLimits::new(Ttl::new(86_400).unwrap(), Ttl::new(30).unwrap()).unwrap();
        let cache = Cache::with_shards(1, TtlLimits::default(), on, BUDGET);
        let now = Instant::now();
        for n in 0..4_000 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 1, 4), now);
            let later = now + Duration::from_secs(2);
            fail(&cache, &wire, RecordType::MX, 30, later);
            assert!(
                cache.accounted_bytes() <= BUDGET,
                "{} bytes at name {n}, over a budget of {BUDGET}",
                cache.accounted_bytes()
            );
        }
    }

    /// A name over its limit sheds what it keeps for the stale window before it
    /// is forgotten whole. The expired set and the fresh one together pass the
    /// limit, so only the shedding lets the fresh one in. Found by review.
    #[test]
    fn a_name_sheds_its_stale_data_before_it_is_forgotten() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let on = StaleLimits::new(Ttl::new(86_400).unwrap(), Ttl::new(30).unwrap()).unwrap();
        let now = Instant::now();
        // A size where the set fits alone and the set with a second one, both
        // fresh, does not. The sizes are found rather than guessed, as the test
        // of a name that grows one type at a time finds its own.
        let largest = (1..=200u8)
            .find(|count| {
                let probe = Cache::with_shards(1, TtlLimits::default(), on, BUDGET);
                probe.insert(
                    Generation::INITIAL,
                    addresses(EXAMPLE, 300, *count),
                    Kept::UNCHECKED,
                    now,
                ) && !probe.insert(
                    Generation::INITIAL,
                    filler(EXAMPLE, RecordType::MX),
                    Kept::UNCHECKED,
                    now,
                )
            })
            .expect("a size where the two together pass the limit");

        let cache = Cache::with_shards(1, TtlLimits::default(), on, BUDGET);
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 1, largest),
            Kept::UNCHECKED,
            now
        ));
        let later = now + Duration::from_secs(5);
        assert!(
            cache.insert(
                Generation::INITIAL,
                filler(EXAMPLE, RecordType::MX),
                Kept::UNCHECKED,
                later
            ),
            "the fresh set was refused with its expired sibling"
        );
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, later).is_some());
    }

    /// The same, with entries two orders of magnitude apart. A bound that holds
    /// only for small entries is not a bound, which is why the limit counts
    /// bytes rather than names.
    ///
    /// Large entries must really be stored, not merely refused: refusing them
    /// all would satisfy a budget assertion on its own and prove nothing. So
    /// the test asserts that the cache ends up mostly full of them.
    #[test]
    fn the_budget_holds_for_large_entries_too() {
        const BUDGET: usize = 256 * 1024;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();
        let mut stored = 0;

        for n in 0..500 {
            let wire = host(n);
            let key = key(&wire);
            // Twice, so this name outranks whatever it displaces.
            let _ = ask(&cache, &key, RecordType::A, now);
            let _ = ask(&cache, &key, RecordType::A, now);
            // Fifty addresses rather than one, so each name is heavy and still
            // inside the one-sixteenth limit.
            if cache.insert(
                Generation::INITIAL,
                addresses(&wire, 300, 50),
                Kept::UNCHECKED,
                now,
            ) {
                stored += 1;
            }
            assert!(
                cache.accounted_bytes() <= BUDGET,
                "{} bytes at name {n}, over a budget of {BUDGET}",
                cache.accounted_bytes()
            );
        }

        assert!(stored > 10, "only {stored} large names were ever stored");
        assert!(
            cache.accounted_bytes() > BUDGET / 2,
            "the cache holds {} bytes of a {BUDGET} budget, so it is not full of them",
            cache.accounted_bytes()
        );
        assert!(
            cache.len() < 500,
            "nothing was dropped, so nothing was bounded"
        );
    }

    /// One name may not take more than a sixteenth of a shard. Without the
    /// rule, one large answer displaces everything else, which is a denial of
    /// service with extra steps.
    #[test]
    fn a_name_larger_than_a_sixteenth_of_the_shard_is_refused() {
        // A sixteenth of this is small enough that a set of many addresses
        // exceeds it, and large enough that an ordinary name does not.
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();

        assert!(
            cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ),
            "an ordinary name was refused"
        );

        let huge = host(1);
        assert!(
            !cache.insert(
                Generation::INITIAL,
                addresses(&huge, 300, 200),
                Kept::UNCHECKED,
                now
            ),
            "an enormous name was admitted"
        );
        assert!(cache.get(&key(&huge), RecordType::A, now).is_none());
        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, now).is_some(),
            "the refused name evicted the one that was already there"
        );
    }

    /// A name already in the cache can grow past the limit one type at a time.
    /// The rule therefore measures the whole entry after the write, not the set
    /// that was added, and a name that grows too large is dropped rather than
    /// left half-updated.
    ///
    /// The sizes are not guessed. Types are added until one is refused, and the
    /// same set is then admitted at a name of its own. A rule that weighed the
    /// incoming set would refuse it in both places, so the second half is what
    /// makes the first half mean anything.
    #[test]
    fn a_name_that_grows_too_large_one_type_at_a_time_is_dropped() {
        // Large enough that one filler set is well inside the one-sixteenth
        // limit, so what refuses a later one is the total rather than the set.
        const BUDGET: usize = 64 * 1024;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();
        let wire = host(2);

        let mut refused_at = None;
        for (n, rtype) in FILLERS.iter().enumerate() {
            if !cache.insert(
                Generation::INITIAL,
                filler(&wire, *rtype),
                Kept::UNCHECKED,
                now,
            ) {
                refused_at = Some(n);
                break;
            }
        }

        let refused_at = refused_at.expect("no set was ever refused, so nothing grew");
        assert!(
            refused_at >= 2,
            "the first set was already too large, so this tests one set and not growth"
        );
        assert!(
            cache.get(&key(&wire), RecordType::A, now).is_none(),
            "the name stayed half-updated"
        );

        // The same set, alone at its own name, fits.
        let alone = host(9);
        assert!(
            cache.insert(
                Generation::INITIAL,
                filler(&alone, FILLERS[refused_at]),
                Kept::UNCHECKED,
                now
            ),
            "the set was too large on its own, so the refusal proved nothing"
        );
        assert!(cache.accounted_bytes() <= BUDGET);
    }

    /// A refused name must leave nothing behind. An earlier version pushed a
    /// key into the eviction list before the refusal and never took it out, so
    /// this cycle grew the list and kept the refused names alive where the
    /// accounting could not see them, until the shard could hold nothing.
    #[test]
    fn refusing_a_name_over_and_over_leaks_nothing() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();
        let wire = host(3);

        let huge = |wire: &[u8]| {
            RecordSet::new(
                (0..200u16)
                    .map(|n| {
                        Record::new(
                            name(wire),
                            Class::IN,
                            Ttl::new(300).unwrap(),
                            RData::Ns(name(&host(usize::from(n)))),
                        )
                    })
                    .collect(),
            )
            .expect("a large set")
        };

        for _ in 0..600 {
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(&wire, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            assert!(!cache.insert(Generation::INITIAL, huge(&wire), Kept::UNCHECKED, now));
        }

        // The shard must still be able to hold an ordinary name afterwards.
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now
        ));
        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, now).is_some(),
            "the shard can no longer keep anything"
        );
        assert!(cache.accounted_bytes() <= BUDGET);
    }

    /// Eviction takes the least recently used of a sample, so a name that is
    /// asked for survives a flood of names that are not. This is a weaker claim
    /// than exact least-recently-used order, which is what sampling buys.
    #[test]
    fn a_name_in_use_outlives_a_flood() {
        const BUDGET: usize = 32 * 1024;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let start = Instant::now();
        let popular = host(0);
        cache.insert(
            Generation::INITIAL,
            addresses(&popular, 3_600, 1),
            Kept::UNCHECKED,
            start,
        );

        let mut survived = 0;
        for n in 1..2_000 {
            let at = start + Duration::from_millis(u64::try_from(n).unwrap_or(0));
            let wire = host(n);
            cache.insert(
                Generation::INITIAL,
                addresses(&wire, 3_600, 1),
                Kept::UNCHECKED,
                at,
            );
            // Asked for on every round, which is what makes it popular.
            if ask(&cache, &key(&popular), RecordType::A, at).is_some() {
                survived += 1;
            }
        }

        assert!(
            survived > 1_500,
            "the name in use survived only {survived} of 1999 rounds of flood"
        );
    }

    /// A name too large to keep must not cost anybody their place on its way to
    /// being refused. A client asking for one over and over would otherwise
    /// drain the shard while nothing was ever stored.
    #[test]
    fn an_oversized_name_evicts_nobody() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();

        // Fill it with ordinary names.
        for n in 0..200 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 300, 1), now);
        }
        let before = cache.len();
        assert!(before > 0);

        // Asked for constantly, so admission would let it in if the size rule
        // did not come first. Without that, admission refuses it on its own and
        // this test passes whether the size rule runs before eviction or after.
        let huge = host(500);
        let huge_key = key(&huge);
        for _ in 0..200 {
            let _ = ask(&cache, &huge_key, RecordType::A, now);
        }
        for _ in 0..100 {
            assert!(
                !cache.insert(
                    Generation::INITIAL,
                    addresses(&huge, 300, 200),
                    Kept::UNCHECKED,
                    now
                ),
                "a name over the size limit was stored"
            );
        }

        assert_eq!(
            cache.len(),
            before,
            "asking for a name too large to keep emptied the cache"
        );
    }

    /// The counting table has to tell two generations of one name apart, while
    /// the shard they live in is still chosen by the name alone.
    ///
    /// Sharing the count means a lookup under the new generation raises the old
    /// entry's count too, so the stale entry defends itself with the traffic
    /// meant for its replacement.
    #[test]
    fn a_generation_is_counted_on_its_own() {
        let cache = cache();
        let old = key(EXAMPLE);
        let next = CacheKey::new(name(EXAMPLE), Class::IN, Generation::new(1));

        assert_ne!(
            cache.counted(&old),
            cache.counted(&next),
            "two generations of one name share a count"
        );
        assert_eq!(
            cache.counted(&old),
            cache.counted(&key(EXAMPLE)),
            "one key counted twice under two different numbers"
        );
        assert_eq!(
            cache.shard_index(&old),
            cache.shard_index(&next),
            "two generations of one name landed in different shards"
        );
    }

    /// And the class, for the same reason.
    #[test]
    fn a_class_is_counted_on_its_own() {
        let cache = cache();
        let internet = key(EXAMPLE);
        let chaos = CacheKey::new(name(EXAMPLE), Class::CH, Generation::INITIAL);
        assert_ne!(cache.counted(&internet), cache.counted(&chaos));
    }

    /// An entry from an older configuration is stale whatever its TTL says, so the current
    /// generation has to be able to take a stale entry's place in a full cache.
    ///
    /// It cannot if the two generations share a count. Every lookup under the
    /// new generation would raise the old entry's count as well, the two would
    /// stay equal for ever, and a rule that admits only on a strictly higher
    /// count could never replace one with the other however often it was asked
    /// for. Found by review.
    #[test]
    fn a_new_generation_can_take_the_place_of_the_old_one() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();

        // A full shard, every name asked for once.
        for n in 0..200 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 3_600, 1), now);
        }
        let held = cache.len();
        assert!(held > 0);

        // One name under the next generation, asked for far more often than
        // anything in the cache.
        let wire = host(0);
        let next = CacheKey::new(name(&wire), Class::IN, Generation::new(1));
        for _ in 0..40 {
            let _ = ask(&cache, &next, RecordType::A, now);
        }

        assert!(
            cache.insert(
                Generation::new(1),
                addresses(&wire, 3_600, 1),
                Kept::UNCHECKED,
                now
            ),
            "a name asked for forty times could not enter a cache of names asked for once"
        );
        assert!(cache.get(&next, RecordType::A, now).is_some());
        assert!(cache.accounted_bytes() <= BUDGET);
    }

    /// Admission on its own: a name asked for once cannot take the place of a
    /// name asked for many times, and one asked for more can.
    ///
    /// This is the rule the flood test relies on, isolated from the eviction
    /// order that also protects the working set there.
    ///
    /// The rule compares the counts of the sketch. Seeded at random, as the
    /// server seeds it, the names that share its counters changed from run to
    /// run: a name asked for once could count two or more and beat a resident
    /// that ageing brought down to one, which is the sketch over-counting as it
    /// may. The test failed about one run in seventy for that. The tests of this
    /// crate seed the hasher with one fixed value (`NameHasher`), so the counters
    /// are the same on every run, and the test still says what it relies on:
    /// the newcomer asked once counts one, every resident counts at least one,
    /// and the name that must enter counts more than every resident.
    ///
    /// The rule also runs only where the newcomer does not fit. The residents
    /// differ in size, so the room that the last eviction left differed, and a
    /// newcomer of one address fitted in it about one run in two hundred and went
    /// in with no comparison at all. The newcomers here carry four addresses, and
    /// the test asks the shard what admission itself will weigh for each: a new
    /// name, small enough to keep, with no room for it. The rule is then the only
    /// thing that decides.
    #[test]
    fn a_name_nobody_asked_for_cannot_enter_a_full_cache() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();

        // A full cache of names in constant use.
        for n in 0..200 {
            let wire = host(n);
            let k = key(&wire);
            for _ in 0..30 {
                let _ = ask(&cache, &k, RecordType::A, now);
            }
            cache.insert(
                Generation::INITIAL,
                addresses(&wire, 3_600, 1),
                Kept::UNCHECKED,
                now,
            );
        }
        assert!(!cache.is_empty());
        let residents: Vec<Vec<u8>> = (0..200)
            .map(host)
            .filter(|wire| cache.get(&key(wire), RecordType::A, now).is_some())
            .collect();
        let coldest = residents
            .iter()
            .map(|wire| cache.times_asked(&key(wire)))
            .min()
            .expect("the cache holds names");
        assert!(
            coldest >= 1,
            "a resident asked for thirty times counts {coldest}, so ageing took more than it may"
        );

        // Asked once, which is what a flooded name looks like. The first name the sketch has
        // no count for yet, so its one ask counts one and no more.
        let once = (900..1_000)
            .map(host)
            .find(|wire| cache.times_asked(&key(wire)) == 0)
            .expect("a name that shares no counter with all four rows of others");
        let _ = ask(&cache, &key(&once), RecordType::A, now);
        assert_eq!(cache.times_asked(&key(&once)), 1);
        // What admission itself weighs for it: a new name, small enough to keep, with no room.
        let pricing = cache.pricing(Generation::INITIAL, &addresses(&once, 3_600, 4));
        assert!(pricing.asks_the_rule(), "no rule is asked: {pricing:?}");
        assert!(
            !cache.insert(
                Generation::INITIAL,
                addresses(&once, 3_600, 4),
                Kept::UNCHECKED,
                now
            ),
            "a name asked for once took the place of one asked thirty times"
        );

        // Asked more often than anything here, which is a name becoming real: until it counts
        // more than every resident, so it beats whichever one the shard offers.
        let wanted = host(1_901);
        let warmest = || {
            residents
                .iter()
                .map(|wire| cache.times_asked(&key(wire)))
                .max()
                .unwrap_or(0)
        };
        for _ in 0..u8::MAX {
            if cache.times_asked(&key(&wanted)) > warmest() {
                break;
            }
            let _ = ask(&cache, &key(&wanted), RecordType::A, now);
        }
        assert!(cache.times_asked(&key(&wanted)) > warmest());
        let pricing = cache.pricing(Generation::INITIAL, &addresses(&wanted, 3_600, 4));
        assert!(pricing.asks_the_rule(), "no rule is asked: {pricing:?}");
        assert!(
            cache.insert(
                Generation::INITIAL,
                addresses(&wanted, 3_600, 4),
                Kept::UNCHECKED,
                now
            ),
            "a name asked for more often than every resident could not enter"
        );
    }

    /// A flood of random names must not evict the entries answering real traffic.
    ///
    /// A working set of twenty names is asked for on every round while two
    /// thousand names nobody will ask for again arrive. Eviction alone loses
    /// this: every newcomer displaces something, so the working set drains
    /// away. Admission is what wins it, because a flooded name is asked for
    /// once and a real one is asked for constantly.
    ///
    /// This proves the outcome and not either mechanism. Admission and the
    /// frequency-first victim overlap here: each on its own keeps the working
    /// set in this scenario, so removing one does not fail this test.
    /// `a_name_nobody_asked_for_cannot_enter_a_full_cache` is what pins
    /// admission by itself.
    #[test]
    fn a_flood_does_not_evict_the_working_set() {
        const BUDGET: usize = 128 * 1024;
        const REAL: usize = 20;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let start = Instant::now();

        // Built once. Parsing a name is not what this test measures, and doing
        // it inside the loop below costs more than the cache does.
        let real: Vec<CacheKey<'static>> = (0..REAL).map(|n| key(&host(n))).collect();
        for n in 0..REAL {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 3_600, 2), start);
        }

        for round in 0..2_000usize {
            let at = start + Duration::from_millis(u64::try_from(round).unwrap_or(0));

            // One real name per round, so a real name is always **less**
            // recent than the junk arriving beside it. Asking for all twenty
            // every round would make them the most recent entries in the cache
            // as well as the most popular, and then plain recency would keep
            // them and the test would pass without admission.
            let _ = ask(&cache, &real[round % REAL], RecordType::A, at);

            // And one name nobody will ever ask for again.
            let junk = host(1_000_000 + round);
            miss_then_insert(&cache, addresses(&junk, 3_600, 2), at);
        }

        let end = start + Duration::from_secs(9);
        let survivors = real
            .iter()
            .filter(|key| cache.get(key, RecordType::A, end).is_some())
            .count();

        assert_eq!(
            survivors,
            REAL,
            "the flood took {} of {REAL} names in constant use",
            REAL - survivors
        );
        assert!(
            cache.accounted_bytes() <= BUDGET,
            "the flood broke the bound"
        );
    }

    /// A name grows past the limit one denial at a time as readily as one
    /// answer at a time, and the rule that catches it is the same rule. It was
    /// not, once: the denial path had its own copy of these checks and left
    /// this one out.
    #[test]
    fn a_name_that_grows_too_large_with_denials_is_dropped() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();
        let wire = host(5);

        // A NODATA under one type after another, until one is refused. The
        // types are arbitrary numbers: what they mean does not matter here,
        // only that each is another entry at the same name.
        let mut refused_at = None;
        for n in 0..200u16 {
            let denial = NegativeAnswer {
                name: name(&wire),
                class: Class::IN,
                rtype: Some(RecordType::new(1000 + n)),
                denial: Denial::new(soa()),
                ttl: Ttl::new(300).unwrap(),
            };
            if !cache.deny(Generation::INITIAL, &denial, Kept::UNCHECKED, now) {
                refused_at = Some(n);
                break;
            }
            // Each one is small on its own, so the entry grows rather than any
            // single denial being too large.
            assert!(cache.accounted_bytes() <= BUDGET);
        }

        assert!(
            refused_at.is_some(),
            "a name grew past the limit one denial at a time"
        );
        assert!(cache.accounted_bytes() <= BUDGET);
    }

    /// Eviction must not lose the accounting. A shard that forgot to subtract
    /// would stop evicting; one that subtracted twice would evict everything.
    #[test]
    fn eviction_keeps_the_accounting_honest() {
        const BUDGET: usize = Cache::MIN_SHARD_BYTES;
        let cache = Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, BUDGET);
        let now = Instant::now();
        for n in 0..1_000 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 300, 1), now);
        }

        // Every name still held is one the accounting must cover, and the
        // total must be a plausible multiple of what one name costs.
        let held = cache.len();
        assert!(held > 0);
        assert!(cache.accounted_bytes() >= held, "the total lost entries");
        assert!(cache.accounted_bytes() <= BUDGET);
    }

    #[test]
    fn a_stored_set_comes_back_whole() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 3),
            Kept::UNCHECKED,
            now,
        );

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(
            hit.set().map_or(0, tadoru_core::RecordSet::count),
            3,
            "a set must not be split"
        );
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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        assert!(cache.get(&key(EXAMPLE), RecordType::AAAA, now).is_none());
    }

    /// The rule that keeps every cache downstream in step with this one: a
    /// served answer carries what is left, not what arrived.
    #[test]
    fn the_served_ttl_counts_down() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            stored,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            stored,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 1, 1),
            Kept::UNCHECKED,
            stored,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 0, 1),
            Kept::UNCHECKED,
            now,
        );

        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_none());
        assert!(cache.is_empty(), "a zero TTL left something behind");
    }

    /// The maximum stops a zone that publishes a week from pinning an answer
    /// that has since changed.
    #[test]
    fn the_maximum_clamps_a_long_ttl() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 7 * 86_400, 1),
            Kept::UNCHECKED,
            now,
        );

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
        untouched.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 1, 1),
            Kept::UNCHECKED,
            now,
        );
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
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        floored.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 1, 1),
            Kept::UNCHECKED,
            now,
        );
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
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        let now = Instant::now();
        floored.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 0, 1),
            Kept::UNCHECKED,
            now,
        );

        assert!(
            floored.is_empty(),
            "a zero TTL was stored because of a floor"
        );
    }

    #[test]
    fn a_second_insert_replaces_the_first() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 3),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(
            hit.set().map_or(0, tadoru_core::RecordSet::count),
            1,
            "the old set survived the new one"
        );
        assert_eq!(cache.len(), 1);
    }

    /// Two types at one name are one entry, written under one lock. This is the shape that a denial
    /// and an answer need, so they cannot disagree.
    #[test]
    fn two_types_at_one_name_are_one_entry() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            mail(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 2),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            mail(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            alias(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );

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
        cache.insert(
            Generation::INITIAL,
            alias(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        assert!(cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_none());
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_some());
    }

    /// A write displaces what it contradicts. A NODATA for the CNAME type says
    /// the name is not an alias, which contradicts nothing stored beside it.
    /// Clearing on it let one query for (name, CNAME) erase every cached type
    /// at the name, an eviction any client can order with one packet. Found by
    /// review.
    #[test]
    fn a_denied_cname_leaves_the_other_types_alone() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 2),
            Kept::UNCHECKED,
            now,
        );
        cache.insert(
            Generation::INITIAL,
            mail(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );
        assert!(deny_type(&cache, EXAMPLE, RecordType::CNAME, 300, now));

        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("the denial evicted the addresses");
        assert!(matches!(hit.value, Value::Positive(_)));
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, now).is_some());
        let denied = cache
            .get(&key(EXAMPLE), RecordType::CNAME, now)
            .expect("the denial itself");
        assert!(matches!(denied.value, Value::NoRecordsOfThisType(_)));
    }

    /// A NODATA for another type also says the name is not an alias, because a
    /// denial is stated past the end of any alias chain (RFC 2308 section 1).
    /// So it removes a cached CNAME the way records of another type do. Two
    /// honest answers across a zone change can otherwise leave both stored,
    /// and the cache then answers one type as an alias while it denies
    /// another. Found by review.
    #[test]
    fn a_denied_type_removes_a_cached_alias() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            alias(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );
        assert!(deny_type(&cache, EXAMPLE, RecordType::A, 300, now));

        assert!(
            cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_none(),
            "the alias outlived the denial that contradicts it"
        );
        let denied = cache
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("the denial itself");
        assert!(matches!(denied.value, Value::NoRecordsOfThisType(_)));
    }

    /// Records of another type and a NODATA for the CNAME type agree: the name
    /// is not an alias. Storing the records keeps the denial, because a write
    /// displaces only what it contradicts. Found by review.
    #[test]
    fn a_record_leaves_a_denied_cname_in_place() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_type(&cache, EXAMPLE, RecordType::CNAME, 300, now));
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        let denied = cache
            .get(&key(EXAMPLE), RecordType::CNAME, now)
            .expect("the addresses evicted the denial they agree with");
        assert!(matches!(denied.value, Value::NoRecordsOfThisType(_)));
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_some());
    }

    fn soa() -> Record<'static> {
        Record::new(
            name(EXAMPLE),
            Class::IN,
            Ttl::new(3_600).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name(b"\x03ns1\x07example\x03com\x00"),
                rname: name(b"\x04root\x07example\x03com\x00"),
                serial: dns_proto::Serial::new(1),
                refresh: 7_200,
                retry: 3_600,
                expire: 604_800,
                minimum: 300,
            }),
        )
    }

    fn negative(wire: &[u8], rtype: Option<RecordType>, ttl: u32) -> NegativeAnswer {
        NegativeAnswer {
            name: name(wire),
            class: Class::IN,
            rtype,
            denial: Denial::new(soa()),
            ttl: Ttl::new(ttl).unwrap(),
        }
    }

    fn deny_name(cache: &Cache, wire: &[u8], ttl: u32, now: Instant) -> bool {
        cache.deny(
            Generation::INITIAL,
            &negative(wire, None, ttl),
            Kept::UNCHECKED,
            now,
        )
    }

    fn deny_type(cache: &Cache, wire: &[u8], rtype: RecordType, ttl: u32, now: Instant) -> bool {
        cache.deny(
            Generation::INITIAL,
            &negative(wire, Some(rtype), ttl),
            Kept::UNCHECKED,
            now,
        )
    }

    /// Limits that keep a bare denial for `seconds`, with the defaults of the rest.
    fn bare_limits(seconds: u32) -> TtlLimits {
        TtlLimits {
            denial_without_soa: Ttl::new(seconds).unwrap(),
            ..TtlLimits::default()
        }
    }

    /// A denial of `wire`, of the name or of `rtype`, with no SOA. `ttl` is the field that a bare
    /// denial has no source for, which the store must not read.
    fn bare_answer(wire: &[u8], rtype: Option<RecordType>, ttl: u32) -> NegativeAnswer {
        NegativeAnswer {
            denial: Denial::bare(),
            ..negative(wire, rtype, ttl)
        }
    }

    /// A bare NXDOMAIN answers its own name alone: `Cache::get` reads it at the name, while
    /// `Cache::denial`, which the walk reads for the names below (RFC 8020), and the `denied_by` of
    /// the survey of a name below give nothing. A denial with an SOA at the same name gives both.
    /// Breaks: drop the filter of `NameEntry::denial`, or of `NameEntry::denies`.
    #[test]
    fn a_bare_nxdomain_reaches_no_name_below() {
        let now = Instant::now();
        let below = b"\x01a\x07example\x03com\x00";
        let bare = Cache::new(bare_limits(300), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        assert!(deny_bare(&bare, EXAMPLE, None, now));
        assert!(matches!(
            bare.get(&key(EXAMPLE), RecordType::A, now)
                .map(|hit| hit.value),
            Some(Value::NameDoesNotExist(_))
        ));
        assert!(bare.denial(&key(EXAMPLE), now).is_none());
        let survey = bare.survey(&name(below), Generation::INITIAL, now, None);
        assert_eq!(survey.denied_by, None);

        let with_soa = Cache::new(bare_limits(300), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        assert!(deny_name(&with_soa, EXAMPLE, 300, now));
        assert!(with_soa.denial(&key(EXAMPLE), now).is_some());
        let survey = with_soa.survey(&name(below), Generation::INITIAL, now, None);
        assert_eq!(survey.denied_by, Some(name(EXAMPLE)));
    }

    /// Store a bare denial, unchecked, through the one call that stores one.
    fn deny_bare(cache: &Cache, wire: &[u8], rtype: Option<RecordType>, now: Instant) -> bool {
        cache.insert_bare_denial(
            Generation::INITIAL,
            &bare_answer(wire, rtype, 0),
            Kept::UNCHECKED,
            now,
        )
    }

    /// `Cache::deny` stores no bare denial, of a name or of a type, because no SOA gives it a
    /// lifetime. The same answers with their SOA are stored.
    #[test]
    fn deny_refuses_a_denial_with_no_soa() {
        let cache = cache();
        let now = Instant::now();
        for rtype in [None, Some(RecordType::MX)] {
            let bare = NegativeAnswer {
                denial: Denial::bare(),
                ..negative(EXAMPLE, rtype, 300)
            };
            assert!(
                !cache.deny(Generation::INITIAL, &bare, Kept::UNCHECKED, now),
                "{rtype:?}"
            );
            assert!(
                cache.get(&key(EXAMPLE), RecordType::MX, now).is_none(),
                "{rtype:?}"
            );
            assert!(cache.denial(&key(EXAMPLE), now).is_none(), "{rtype:?}");
        }
        assert!(deny_type(&cache, EXAMPLE, RecordType::MX, 300, now));
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, now).is_some());
        assert!(deny_name(&cache, EXAMPLE, 300, now));
        assert!(cache.denial(&key(EXAMPLE), now).is_some());
    }

    /// An NXDOMAIN says the name does not exist at all, so it answers a later
    /// question about any type there. Keying by name alone gives that for free.
    #[test]
    fn a_denied_name_answers_every_type() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 300, now));

        for rtype in [RecordType::A, RecordType::AAAA, RecordType::MX] {
            let hit = cache.get(&key(EXAMPLE), rtype, now).expect("a denial");
            assert!(matches!(hit.value, Value::NameDoesNotExist(_)), "{rtype}");
        }
    }

    /// A NODATA denies one type and says nothing about the rest. The name
    /// exists; it simply holds nothing of that type.
    #[test]
    fn a_denied_type_leaves_the_other_types_alone() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_type(&cache, EXAMPLE, RecordType::AAAA, 300, now));

        let hit = cache
            .get(&key(EXAMPLE), RecordType::AAAA, now)
            .expect("a denial");
        assert!(matches!(hit.value, Value::NoRecordsOfThisType(_)));
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_none());
    }

    /// A denial lives no longer than its proof allows, for a Secure proof and an opt-out one. The
    /// SOA gives 300 seconds, and the proof 60.
    #[test]
    fn a_denial_lives_no_longer_than_its_proof() {
        let now = Instant::now();
        for validation in [
            Validation::Secure,
            Validation::Insecure(tadoru_core::Unsigned::OptOut),
        ] {
            let cache = cache();
            let kept = validation.kept().unwrap().with_ttl(Ttl::new(60).unwrap());
            assert!(cache.deny(
                Generation::INITIAL,
                &negative(EXAMPLE, None, 300),
                kept,
                now
            ));
            let hit = cache.get(&key(EXAMPLE), RecordType::A, now).unwrap();
            assert_eq!(hit.validation, validation);
            assert_eq!(hit.stored, Ttl::new(60).unwrap(), "{validation:?}");
        }
    }

    /// The name has ceased to exist, so what was remembered about its types is
    /// a statement about a name that is not there. One mutation, one lock.
    #[test]
    fn a_denied_name_clears_what_was_stored_under_its_types() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 2),
            Kept::UNCHECKED,
            now,
        );
        assert!(deny_name(&cache, EXAMPLE, 300, now));

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert!(
            matches!(hit.value, Value::NameDoesNotExist(_)),
            "the old address outlived the denial"
        );
    }

    /// And the other way. The name exists after all, so the denial goes.
    #[test]
    fn an_answer_clears_the_denial() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 300, now));
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert!(matches!(hit.value, Value::Positive(_)));
        // And the denial no longer answers for other types either.
        assert!(cache.get(&key(EXAMPLE), RecordType::MX, now).is_none());
    }

    /// An entry that has expired must not hide a denial that has not. The two
    /// have their own lifetimes, so this happens whenever the shorter one is
    /// the per-type entry.
    #[test]
    fn an_expired_type_does_not_hide_a_live_denial() {
        let cache = cache();
        let stored = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 60, 1),
            Kept::UNCHECKED,
            stored,
        );
        // The denial arrives later and outlives the address.
        assert!(deny_name(&cache, EXAMPLE, 3_600, stored));
        // Which cleared the address, so put one back with a shorter life.
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 60, 1),
            Kept::UNCHECKED,
            stored,
        );

        let later = stored + Duration::from_secs(120);
        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, later).is_none(),
            "an expired address answered"
        );
    }

    /// And a live entry is not hidden by a denial, whichever was written last.
    /// Writing either clears the other, so this is the shape rather than a
    /// rule that has to be enforced.
    #[test]
    fn a_live_answer_is_not_hidden_by_a_denial() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 3_600, now));
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert!(matches!(hit.value, Value::Positive(_)));
    }

    /// A denial expires like anything else, and the name is then unknown rather
    /// than known not to exist.
    #[test]
    fn a_denial_expires() {
        let cache = cache();
        let stored = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 60, stored));

        let later = stored + Duration::from_secs(120);
        assert!(cache.get(&key(EXAMPLE), RecordType::A, later).is_none());
    }

    /// The remaining lifetime counts down, the same as a positive answer's,
    /// because a client caching a denial must expire it in step with us.
    #[test]
    fn a_denial_serves_the_time_it_has_left() {
        let cache = cache();
        let stored = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 300, stored));

        let later = stored + Duration::from_secs(100);
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("live");
        assert_eq!(hit.ttl.seconds(), 200);
    }

    /// The operator's ceiling applies to a denial as it does to an answer.
    #[test]
    fn the_maximum_clamps_a_long_denial() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 7 * 86_400, now));

        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.ttl.seconds(), TtlLimits::DAY);
    }

    /// A denial with no lifetime is not stored, for the same reason a zero TTL
    /// answer is not: it is an instruction rather than a small number.
    #[test]
    fn a_denial_with_no_lifetime_is_not_stored() {
        let cache = cache();
        let now = Instant::now();
        assert!(!deny_name(&cache, EXAMPLE, 0, now));
        assert!(cache.is_empty());
    }

    fn fail(cache: &Cache, wire: &[u8], rtype: RecordType, ttl: u32, now: Instant) -> bool {
        cache.fail(
            Generation::INITIAL,
            name(wire),
            Class::IN,
            rtype,
            Ttl::new(ttl).unwrap(),
            now,
        )
    }

    /// A failure says the asking did not work, not that the name changed.
    /// Erasing a cached alias to record it would throw away real knowledge to
    /// record the absence of some.
    #[test]
    fn a_failure_does_not_clear_what_is_known_about_the_name() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            alias(EXAMPLE, 300),
            Kept::UNCHECKED,
            now,
        );
        assert!(fail(&cache, EXAMPLE, RecordType::A, 60, now));

        assert!(
            cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_some(),
            "a failure erased a cached alias"
        );
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert!(matches!(hit.value, Value::Failed));
    }

    /// And it does not erase a denial either, which is knowledge of the same
    /// kind: the name does not exist, whatever this one question did.
    #[test]
    fn a_failure_does_not_clear_a_denial() {
        let cache = cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 300, now));
        assert!(fail(&cache, EXAMPLE, RecordType::A, 60, now));

        let hit = cache
            .get(&key(EXAMPLE), RecordType::MX, now)
            .expect("a hit");
        assert!(
            matches!(hit.value, Value::NameDoesNotExist(_)),
            "a failure erased the denial that answered every other type"
        );
    }

    /// A failure sits beside the data of its type rather than in its place, so the
    /// expired answer that serve-stale reads survives it. Before, the failure took
    /// the slot of that answer.
    ///
    /// A test of `NameEntry` alone. Through the cache, the sweep before each
    /// write keeps the answer only while a stale window is on, which
    /// `a_failure_after_the_ttl_keeps_the_answer_for_the_window` tests.
    #[test]
    fn a_failure_keeps_the_data_of_its_type() {
        let now = Instant::now();
        let later = now + Duration::from_secs(20);
        let mut entry = NameEntry::default();
        entry.insert(
            addresses(EXAMPLE, 10, 1).into(),
            stored(Ttl::new(10).unwrap(), now + Duration::from_secs(10), 0),
        );
        entry.fail(
            RecordType::A,
            Value::Failed,
            stored(Ttl::new(30).unwrap(), later + Duration::from_secs(30), 1),
        );

        let held = entry
            .types
            .get(&RecordType::A)
            .expect("the expired answer is still held");
        assert!(matches!(held.value, Value::Positive(_)));
        let hit = entry
            .get(RecordType::A, later, 2)
            .expect("the failure answers");
        assert!(matches!(hit.value, Value::Failed));
    }

    /// What reads first: live data of the type, then a live failure of the type,
    /// then a live denial. That is the order the one slot gave.
    #[test]
    fn data_answers_before_a_failure_and_a_failure_before_a_denial() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3_600);
        let ttl = Ttl::new(3_600).unwrap();
        let mut entry = NameEntry::default();
        entry.deny(Denial::new(soa()), stored(ttl, hour, 0));
        entry.fail(RecordType::A, Value::Failed, stored(ttl, hour, 0));
        let hit = entry.get(RecordType::A, now, 1).expect("a hit");
        assert!(
            matches!(hit.value, Value::Failed),
            "the failure before the denial"
        );
        let other = entry.get(RecordType::MX, now, 1).expect("a hit");
        assert!(matches!(other.value, Value::NameDoesNotExist(_)));

        // Data first and the failure after it, because `fail` leaves the data
        // and a write of data clears the failure. The other order never holds
        // both. Found by review.
        let mut entry = NameEntry::default();
        entry.insert(addresses(EXAMPLE, 3_600, 1).into(), stored(ttl, hour, 0));
        entry.fail(RecordType::A, Value::Failed, stored(ttl, hour, 0));
        assert_eq!(entry.failures.len(), 1, "both are held");
        let hit = entry.get(RecordType::A, now, 1).expect("a hit");
        assert!(
            matches!(hit.value, Value::Positive(_)),
            "the data before the failure"
        );
    }

    /// The writes that replaced a failure when it lived in `types` clear it now,
    /// and no others do: data of its own type, a positive alias, and a denial.
    #[test]
    fn the_writes_that_replaced_a_failure_clear_it() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3_600);
        let ttl = Ttl::new(3_600).unwrap();
        let failed = |entry: &NameEntry, rtype| {
            entry
                .get(rtype, now, 1)
                .is_some_and(|hit| matches!(hit.value, Value::Failed))
        };
        let with_failures = || {
            let mut entry = NameEntry::default();
            entry.fail(RecordType::A, Value::Failed, stored(ttl, hour, 0));
            entry.fail(RecordType::MX, Value::Failed, stored(ttl, hour, 0));
            entry
        };

        let mut entry = with_failures();
        entry.insert(addresses(EXAMPLE, 3_600, 1).into(), stored(ttl, hour, 0));
        assert!(!failed(&entry, RecordType::A), "data of its type clears it");
        assert!(
            failed(&entry, RecordType::MX),
            "data of another type leaves it"
        );

        let mut entry = with_failures();
        entry.insert(alias(EXAMPLE, 3_600).into(), stored(ttl, hour, 0));
        assert!(
            !failed(&entry, RecordType::MX),
            "a positive alias clears every type"
        );

        let mut entry = with_failures();
        entry.deny(Denial::new(soa()), stored(ttl, hour, 0));
        assert!(entry.failures.is_empty(), "a denial clears every type");

        let mut entry = with_failures();
        entry.fail(
            RecordType::A,
            Value::Failed,
            stored(Ttl::new(60).unwrap(), now + Duration::from_secs(60), 0),
        );
        assert_eq!(
            entry.failures.len(),
            2,
            "a second failure of one type replaces the first"
        );
    }

    /// A name that holds only a denial is as old as its last use. Before, it read
    /// as never used, and eviction took it first while clients asked for it.
    #[test]
    fn a_denied_name_is_as_old_as_its_last_use() {
        let now = Instant::now();
        let mut entry = NameEntry::default();
        entry.deny(
            Denial::new(soa()),
            stored(Ttl::new(300).unwrap(), now + Duration::from_secs(300), 3),
        );
        assert_eq!(entry.last_used(), 3);
        entry.denial(now, 9).expect("a live denial");
        assert_eq!(entry.last_used(), 9, "the read counted as a use");
    }

    /// A window with a stale answer time to live of zero is the pair RFC 8767
    /// section 4 forbids, so it cannot be built. Off can, and the pair survives
    /// its trip through one word.
    #[test]
    fn stale_limits_refuse_a_zero_answer_ttl() {
        let day = Ttl::new(86_400).unwrap();
        assert_eq!(StaleLimits::new(day, Ttl::ZERO), None);
        assert_eq!(
            StaleLimits::new(Ttl::ZERO, Ttl::ZERO),
            Some(StaleLimits::OFF)
        );
        let limits = StaleLimits::new(day, Ttl::new(30).unwrap()).unwrap();
        assert_eq!(StaleLimits::from_bits(limits.to_bits()), limits);
        assert_eq!(limits.window(), day);
        assert_eq!(limits.answer().seconds(), 30);
    }

    /// The sweep keeps a record set and a denial for the window past their TTL,
    /// and drops them after it. A failure has no window.
    #[test]
    fn the_sweep_keeps_data_for_the_window_and_a_failure_for_its_life() {
        let now = Instant::now();
        let ttl = Ttl::new(10).unwrap();
        let ends = now + Duration::from_secs(10);
        let window = Duration::from_secs(60);
        let mut entry = NameEntry::default();
        entry.insert(addresses(EXAMPLE, 10, 1).into(), stored(ttl, ends, 0));
        entry.fail(RecordType::MX, Value::Failed, stored(ttl, ends, 0));

        entry.expire(now + Duration::from_secs(30), window);
        assert!(entry.holds(RecordType::A), "kept inside the window");
        assert!(entry.failures.is_empty(), "a failure has no window");
        assert!(
            entry
                .get(RecordType::A, now + Duration::from_secs(30), 1)
                .is_none(),
            "a fresh read still finds nothing"
        );
        entry.expire(now + Duration::from_secs(71), window);
        assert!(!entry.holds(RecordType::A), "gone after the window");

        let mut denied = NameEntry::default();
        denied.deny(Denial::new(soa()), stored(ttl, ends, 0));
        let inside = now + Duration::from_secs(30);
        denied.expire(inside, window);
        assert!(denied.denial.is_some(), "a denial is kept too");
        assert!(
            denied.get(RecordType::A, inside, 1).is_none() && denied.denial(inside, 1).is_none(),
            "a kept denial reaches no reader of fresh data. Found by review."
        );
    }

    /// Through the cache: a failure written after the TTL of an answer leaves the
    /// answer in place while the window lasts, which is the loss the last change
    /// left open. With serve-stale off, the sweep drops it as it always did.
    #[test]
    fn a_failure_after_the_ttl_keeps_the_answer_for_the_window() {
        let now = Instant::now();
        let later = now + Duration::from_secs(20);
        let on = StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        for (stale, kept) in [(on, true), (StaleLimits::OFF, false)] {
            let cache = Cache::with_shards(1, TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
            assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));
            assert!(fail(&cache, EXAMPLE, RecordType::A, 30, later));
            let held = cache.shards[0]
                .read()
                .unwrap()
                .holds(&key(EXAMPLE), RecordType::A);
            assert_eq!(held, kept, "{stale:?}");
        }
    }

    /// A reload that turns the window off applies at the next write of a name,
    /// rather than waiting out the window of what is held.
    #[test]
    fn a_reload_to_off_drops_kept_data_at_the_next_write() {
        let now = Instant::now();
        let on = StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        let cache = Cache::with_shards(1, TtlLimits::default(), on, Cache::DEFAULT_BYTES);
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));
        cache.reload(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        assert_eq!(cache.stale_limits(), StaleLimits::OFF);
        assert!(fail(
            &cache,
            EXAMPLE,
            RecordType::A,
            30,
            now + Duration::from_secs(20)
        ));
        let held = cache.shards[0]
            .read()
            .unwrap()
            .holds(&key(EXAMPLE), RecordType::A);
        assert!(!held);
    }

    fn stale_cache() -> Cache {
        let on = StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        Cache::with_shards(1, TtlLimits::default(), on, Cache::DEFAULT_BYTES)
    }

    /// Inside its time to live a hit is fresh with what is left. Past it and
    /// inside the window it is stale with the stale answer time to live, and
    /// after the window it is gone. `Cache::get` never sees the stale one.
    #[test]
    fn get_or_stale_answers_fresh_then_stale_then_nothing() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));

        let fresh = cache
            .get_or_stale(
                &key(EXAMPLE),
                RecordType::A,
                now + Duration::from_secs(4),
                WALL,
            )
            .expect("a fresh hit");
        assert_eq!(fresh.freshness, Freshness::Fresh);
        assert_eq!(fresh.ttl.seconds(), 6);

        let later = now + Duration::from_secs(40);
        let stale = cache
            .get_or_stale(&key(EXAMPLE), RecordType::A, later, WALL)
            .expect("a stale hit");
        assert_eq!(stale.freshness, Freshness::Stale);
        assert_eq!(stale.ttl.seconds(), 30, "the stale answer time to live");
        assert!(stale.set().is_some());
        assert!(cache.get(&key(EXAMPLE), RecordType::A, later).is_none());

        let gone = now + Duration::from_secs(71);
        assert!(
            cache
                .get_or_stale(&key(EXAMPLE), RecordType::A, gone, WALL)
                .is_none()
        );
    }

    /// With serve-stale off, the reader answers what `get` answers.
    #[test]
    fn get_or_stale_with_serve_stale_off_is_get() {
        let cache = cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));
        let later = now + Duration::from_secs(11);
        assert!(
            cache
                .get_or_stale(&key(EXAMPLE), RecordType::A, later, WALL)
                .is_none()
        );
        let hit = cache
            .get_or_stale(&key(EXAMPLE), RecordType::A, now, WALL)
            .expect("a fresh hit");
        assert_eq!(hit.freshness, Freshness::Fresh);

        // A denial and a failure, fresh and past their time to live. Each answers
        // as `get` does, except that a failure is never a hit here. Found by
        // review.
        let denied = host(3);
        assert!(deny_name(&cache, &denied, 10, now));
        let read = |wire: &[u8], at| {
            (
                cache
                    .get(&key(wire), RecordType::A, at)
                    .map(|hit| hit.value),
                cache
                    .get_or_stale(&key(wire), RecordType::A, at, WALL)
                    .map(|hit| hit.value),
            )
        };
        let (plain, either) = read(&denied, now);
        assert_eq!(plain, either);
        assert!(matches!(either, Some(Value::NameDoesNotExist(_))));
        assert_eq!(read(&denied, later), (None, None));
        let failed = host(4);
        assert!(fail(&cache, &failed, RecordType::A, 10, now));
        let (plain, either) = read(&failed, now);
        assert!(matches!(plain, Some(Value::Failed)));
        assert_eq!(either, None, "a failure is never a hit of the stale reader");
    }

    /// A failure stands in front of the data for `get`, and the stale reader
    /// reads past it to the data the failure hides.
    #[test]
    fn get_or_stale_reads_past_a_failure() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));
        let later = now + Duration::from_secs(20);
        assert!(fail(&cache, EXAMPLE, RecordType::A, 30, later));

        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("the failure");
        assert!(matches!(hit.value, Value::Failed));
        let stale = cache
            .get_or_stale(&key(EXAMPLE), RecordType::A, later, WALL)
            .expect("the stale answer");
        assert!(stale.set().is_some(), "{:?}", stale.value);
        assert_eq!(stale.freshness, Freshness::Stale);
        assert!(
            cache
                .get_or_stale(&key(EXAMPLE), RecordType::MX, later, WALL)
                .is_none(),
            "a failure alone is never a stale hit"
        );
    }

    /// A denial has a window too, and a stale one carries the stale answer time
    /// to live, as its SOA record will.
    #[test]
    fn a_stale_denial_is_a_stale_hit() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(deny_name(&cache, EXAMPLE, 10, now));
        let later = now + Duration::from_secs(40);
        let hit = cache
            .get_or_stale(&key(EXAMPLE), RecordType::MX, later, WALL)
            .expect("a stale denial");
        assert!(matches!(hit.value, Value::NameDoesNotExist(_)));
        assert_eq!(hit.freshness, Freshness::Stale);
        assert_eq!(hit.ttl.seconds(), 30);
    }

    /// A NODATA has a window as well, as a record set and a name-wide denial do.
    /// Found by review.
    #[test]
    fn a_stale_nodata_is_a_stale_hit() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(deny_type(&cache, EXAMPLE, RecordType::MX, 10, now));
        let hit = cache
            .get_or_stale(
                &key(EXAMPLE),
                RecordType::MX,
                now + Duration::from_secs(40),
                WALL,
            )
            .expect("a stale NODATA");
        assert!(matches!(hit.value, Value::NoRecordsOfThisType(_)));
        assert_eq!(hit.freshness, Freshness::Stale);
        assert_eq!(hit.ttl.seconds(), 30);
    }

    /// A hit carries the stored time to live and the expiry the prefetch rule
    /// reads, and the claim of one entry answers true once, for that entry alone,
    /// while it lives. A new write starts unclaimed.
    #[test]
    fn the_claim_is_once_per_entry_and_life() {
        let cache = cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 300, 1), now));
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.stored.seconds(), 300);
        assert_eq!(hit.expires_at, now + Duration::from_secs(300));

        assert!(cache.claim(&key(EXAMPLE), RecordType::A, hit.expires_at, now));
        assert!(
            !cache.claim(&key(EXAMPLE), RecordType::A, hit.expires_at, now),
            "a second claim in one life"
        );
        let other = hit.expires_at + Duration::from_secs(1);
        assert!(
            !cache.claim(&key(EXAMPLE), RecordType::A, other, now),
            "another entry"
        );
        assert!(
            !cache.claim(&key(EXAMPLE), RecordType::MX, hit.expires_at, now),
            "another type"
        );

        let later = now + Duration::from_secs(10);
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            later
        ));
        let fresh = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("a hit");
        assert!(
            cache.claim(&key(EXAMPLE), RecordType::A, fresh.expires_at, later),
            "a new write starts unclaimed"
        );
        // The same entry, asked after its time to live: nothing to claim.
        let short = super::tests::cache();
        assert!(miss_then_insert(&short, addresses(EXAMPLE, 10, 1), now));
        let hit = short.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        let past = hit.expires_at + Duration::from_millis(1);
        assert!(
            !short.claim(&key(EXAMPLE), RecordType::A, hit.expires_at, past),
            "an entry past its time to live cannot be claimed"
        );
    }

    /// A client's hit marks an entry asked through `mark_asked`, a read through `get` does not, and
    /// a peek sees an expired entry without marking or touching it.
    #[test]
    fn mark_asked_marks_and_a_peek_counts_nothing() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 10, 1), now));
        let peeked = cache.peek(&key(EXAMPLE), RecordType::A, now).expect("held");
        assert!(!peeked.asked, "a peek is not a hit");
        assert!(cache.get(&key(EXAMPLE), RecordType::A, now).is_some());
        assert!(
            !cache
                .peek(&key(EXAMPLE), RecordType::A, now)
                .expect("held")
                .asked,
            "a read through get marks nothing"
        );
        cache.mark_asked(&key(EXAMPLE), &[RecordType::A, RecordType::CNAME], now);
        assert!(
            cache
                .peek(&key(EXAMPLE), RecordType::A, now)
                .expect("held")
                .asked
        );

        let later = now + Duration::from_secs(20);
        let expired = cache
            .peek(&key(EXAMPLE), RecordType::A, later)
            .expect("still held");
        assert!(!expired.live && expired.positive);
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 10, 1),
            Kept::UNCHECKED,
            later
        ));
        assert!(
            !cache
                .peek(&key(EXAMPLE), RecordType::A, later)
                .expect("held")
                .asked,
            "a write starts unasked"
        );
    }

    /// The rule of the tests of `lookup`: due in the last half of the life of an entry stored for
    /// a second or more.
    fn due_rule() -> Prefetch {
        Prefetch::new(50, Ttl::new(1).unwrap()).unwrap()
    }

    /// A client's read that drops `dropped`.
    fn asked(dropped: Option<Validation>) -> LookupMode {
        LookupMode::Asked(ClientRead {
            prefetch: due_rule(),
            dropped,
        })
    }

    fn look(cache: &Cache, wire: &[u8], mode: LookupMode, now: Instant) -> LookupResult {
        cache.lookup(&key(wire), RecordType::A, mode, now)
    }

    const WWW: &[u8] = b"\x03www\x07example\x03com\x00";
    const NONE: &[u8] = b"\x04none\x07example\x03com\x00";

    /// A read counts its name once for admission, whatever it finds and however many types it
    /// reads there, and a stale read counts nothing.
    /// Break: record twice in `lookup`, or record in the stale mode.
    #[test]
    fn a_lookup_counts_the_name_once_and_a_stale_lookup_not_at_all() {
        let cache = stale_cache();
        let now = Instant::now();
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 10, 1),
            Kept::UNCHECKED,
            now
        ));
        assert!(cache.insert(Generation::INITIAL, alias(WWW, 10), Kept::UNCHECKED, now));
        let times = |wire: &[u8]| cache.times_asked(&key(wire));
        assert_eq!([times(EXAMPLE), times(WWW), times(NONE)], [0, 0, 0]);

        assert!(matches!(
            look(&cache, EXAMPLE, LookupMode::Fresh, now),
            LookupResult::Answer { .. }
        ));
        assert!(matches!(
            look(&cache, NONE, LookupMode::Fresh, now),
            LookupResult::Nothing
        ));
        assert!(matches!(
            look(&cache, WWW, LookupMode::Fresh, now),
            LookupResult::Alias(_)
        ));
        assert_eq!([times(EXAMPLE), times(WWW), times(NONE)], [1, 1, 1]);

        let stale = now + Duration::from_secs(20);
        let read = look(&cache, EXAMPLE, LookupMode::Stale { wall: WALL }, stale);
        assert!(matches!(read, LookupResult::Answer { .. }), "{read:?}");
        assert_eq!(times(EXAMPLE), 1, "a stale read counts nothing");
        look(&cache, EXAMPLE, LookupMode::Claiming(due_rule()), now);
        look(&cache, EXAMPLE, asked(None), now);
        assert_eq!(times(EXAMPLE), 3);
    }

    /// What a test reads of one read: the variant, the value, the time to live and the freshness.
    type Shape = (&'static str, &'static str, u32, Freshness);

    /// What one read gives for each thing a name can hold: the type before a failure of it, the
    /// failure before an alias, the alias where nothing answers the type, and a stale entry for
    /// the stale read alone. Each row is the variant, the value, the time to live and the
    /// freshness, written by hand.
    /// Break: read CNAME before the type in `lookup`.
    #[test]
    fn a_lookup_answers_as_get_then_cname_does() {
        let cache = stale_cache();
        let now = Instant::now();
        let at = |label: &str| {
            let mut wire = vec![label.len() as u8];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(EXAMPLE);
            wire
        };
        let unchecked = Kept::UNCHECKED;
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(&at("pos"), 10, 1),
            unchecked,
            now
        ));
        assert!(deny_type(&cache, &at("nodata"), RecordType::A, 60, now));
        assert!(deny_name(&cache, &at("nx"), 60, now));
        assert!(fail(&cache, &at("failed"), RecordType::A, 5, now));
        assert!(fail(&cache, &at("aliasfailed"), RecordType::CNAME, 5, now));
        assert!(cache.insert(Generation::INITIAL, alias(&at("alias"), 10), unchecked, now));
        assert!(cache.insert(Generation::INITIAL, alias(&at("both"), 10), unchecked, now));
        assert!(fail(&cache, &at("both"), RecordType::A, 5, now));

        let shape = |found: LookupResult| -> Shape {
            let (variant, hit) = match found {
                LookupResult::Answer { hit, .. } => ("answer", hit),
                LookupResult::Alias(hit) => ("alias", hit),
                LookupResult::Nothing => return ("nothing", "", 0, Freshness::Fresh),
            };
            let value = match hit.value {
                Value::Positive(_) => "records",
                Value::NameDoesNotExist(_) => "nxdomain",
                Value::NoRecordsOfThisType(_) => "nodata",
                Value::Failed => "failed",
                Value::Bogus(_) => "bogus",
            };
            (variant, value, hit.ttl.seconds(), hit.freshness)
        };
        let fresh = LookupMode::Fresh;
        let stale = LookupMode::Stale { wall: WALL };
        let later = now + Duration::from_secs(20);
        use Freshness::{Fresh, Stale};
        let rows: [(&str, LookupMode, Instant, Shape); 12] = [
            ("pos", fresh, now, ("answer", "records", 10, Fresh)),
            ("nodata", fresh, now, ("answer", "nodata", 60, Fresh)),
            ("nx", fresh, now, ("answer", "nxdomain", 60, Fresh)),
            ("failed", fresh, now, ("answer", "failed", 5, Fresh)),
            ("aliasfailed", fresh, now, ("alias", "failed", 5, Fresh)),
            ("alias", fresh, now, ("alias", "records", 10, Fresh)),
            ("both", fresh, now, ("answer", "failed", 5, Fresh)),
            ("pos", fresh, later, ("nothing", "", 0, Fresh)),
            ("pos", stale, now, ("answer", "records", 10, Fresh)),
            ("pos", stale, later, ("answer", "records", 30, Stale)),
            ("alias", stale, later, ("alias", "records", 30, Stale)),
            // A stale read never answers with a failure, so it reads past it to the alias.
            ("both", stale, now, ("alias", "records", 10, Fresh)),
        ];
        for (label, mode, when, want) in rows {
            let found = cache.lookup(&key(&at(label)), RecordType::A, mode, when);
            assert_eq!(shape(found), want, "{label} {mode:?}");
        }
    }

    /// A Secure set inside the stale window whose signature `ends`, read stale at `wall`, beside an
    /// unsigned alias at the same name when `with_alias`.
    fn signed_stale(with_alias: bool, ends: u32) -> (Cache, Instant) {
        let now = Instant::now();
        let cache = Cache::with_shards(
            1,
            TtlLimits::default(),
            StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
            Cache::DEFAULT_BYTES,
        );
        let rrsig = dns_proto::Rrsig::new(
            RecordType::A,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            ends,
            WALL - 3_600,
            7,
            name(EXAMPLE),
            vec![0; 64],
        );
        let signature = Record::new(
            name(EXAMPLE),
            Class::IN,
            Ttl::new(10).unwrap(),
            RData::Rrsig(rrsig),
        );
        let set = addresses(EXAMPLE, 10, 1)
            .with_signatures(vec![signature])
            .unwrap();
        assert!(cache.insert(
            Generation::INITIAL,
            set,
            Validation::Secure.kept().unwrap(),
            now
        ));
        if with_alias {
            assert!(cache.insert(
                Generation::INITIAL,
                alias(EXAMPLE, 10),
                Kept::UNCHECKED,
                now
            ));
        }
        (cache, now)
    }

    /// A stale read of a Secure set past the end of its signature serves nothing of it, so the read
    /// goes on to an alias at the name, or finds nothing.
    /// Break: build the stale hit of `lookup` without the test of the signatures.
    #[test]
    fn a_stale_lookup_skips_a_set_past_its_signatures() {
        let ends = WALL + 20;
        let stale = |cache: &Cache, now: Instant| {
            let later = now + Duration::from_secs(15);
            cache.lookup(
                &key(EXAMPLE),
                RecordType::A,
                LookupMode::Stale { wall: ends + 60 },
                later,
            )
        };
        let (alone, now) = signed_stale(false, ends);
        assert_eq!(stale(&alone, now), LookupResult::Nothing);
        let (beside, now) = signed_stale(true, ends);
        match stale(&beside, now) {
            LookupResult::Alias(hit) => {
                assert_eq!(hit.freshness, Freshness::Stale);
                assert_eq!(hit.ttl.seconds(), 30);
            }
            other => panic!("the alias, not {other:?}"),
        }
    }

    /// A stale read of a Secure set lives no longer than its signature: 7 seconds left of it, under
    /// a stale answer time to live of 30.
    /// Break: build the stale hit of `lookup` without the cap of the signatures.
    #[test]
    fn a_stale_lookup_caps_its_ttl_at_the_signatures() {
        let (cache, now) = signed_stale(false, WALL + 7);
        let later = now + Duration::from_secs(15);
        match cache.lookup(
            &key(EXAMPLE),
            RecordType::A,
            LookupMode::Stale { wall: WALL },
            later,
        ) {
            LookupResult::Answer { hit, claimed } => {
                assert_eq!(hit.ttl.seconds(), 7);
                assert_eq!(hit.freshness, Freshness::Stale);
                assert!(!claimed);
            }
            other => panic!("the stale set, not {other:?}"),
        }
    }

    /// Whether the read claimed.
    fn claimed(found: LookupResult) -> bool {
        match found {
            LookupResult::Answer { claimed, .. } => claimed,
            other => panic!("an answer, not {other:?}"),
        }
    }

    /// The claim of an entry that the rule makes due goes to the first read of it, and to no read
    /// after. An entry that is not due, a denial, and a read that may not claim take nothing.
    /// Break: drop the `swap` of the claim, so each read claims.
    #[test]
    fn two_lookups_of_a_due_entry_give_one_claim() {
        let cache = cache();
        let now = Instant::now();
        let claiming = LookupMode::Claiming(due_rule());
        let peeked = |wire: &[u8]| cache.peek(&key(wire), RecordType::A, now).unwrap().claimed;
        for wire in [EXAMPLE, WWW, NONE] {
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(wire, 10, 1),
                Kept::UNCHECKED,
                now
            ));
        }
        // 4 of 10 seconds left, inside the last half.
        let due = now + Duration::from_secs(6);
        assert!(claimed(look(&cache, EXAMPLE, claiming, due)));
        assert!(
            !claimed(look(&cache, EXAMPLE, claiming, due)),
            "one claim in a life"
        );
        assert!(peeked(EXAMPLE));

        // 9 of 10 seconds left: not due.
        assert!(!claimed(look(
            &cache,
            WWW,
            claiming,
            now + Duration::from_secs(1)
        )));
        assert!(!peeked(WWW));
        // Due, and a read that may not claim.
        assert!(!claimed(look(&cache, NONE, LookupMode::Fresh, due)));
        assert!(!peeked(NONE));
        // A due denial.
        let nx = b"\x02nx\x07example\x03com\x00";
        assert!(deny_name(&cache, nx, 10, now));
        assert!(!claimed(look(&cache, nx, claiming, due)));
    }

    /// Eight threads that read one due entry at one moment take one claim between them.
    /// Break: drop the test of `claimed` in the claim.
    #[test]
    fn threads_that_look_up_one_due_entry_claim_it_once() {
        let cache = cache();
        let now = Instant::now();
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 10, 1),
            Kept::UNCHECKED,
            now
        ));
        let due = now + Duration::from_secs(6);
        let gate = std::sync::Barrier::new(8);
        let claims = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        gate.wait();
                        claimed(look(&cache, EXAMPLE, LookupMode::Claiming(due_rule()), due))
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|claimed| *claimed)
                .count()
        });
        assert_eq!(claims, 1);
    }

    /// A client's read marks the entry that answers the type it asked, where the answer stands.
    /// Another read marks nothing, a failure marks nothing, an answer in the state the reader drops
    /// marks nothing, and an alias waits for the end of its chain.
    /// Break: mark on every read, mark a failure, or leave out the test of `dropped`.
    #[test]
    fn an_asked_lookup_marks_an_answer_that_stands() {
        let cache = cache();
        let now = Instant::now();
        let marked = |wire: &[u8], rtype| cache.peek(&key(wire), rtype, now).unwrap().asked;
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 10, 1),
            Kept::UNCHECKED,
            now
        ));
        look(&cache, EXAMPLE, LookupMode::Fresh, now);
        look(&cache, EXAMPLE, LookupMode::Claiming(due_rule()), now);
        assert!(
            !marked(EXAMPLE, RecordType::A),
            "a read that is no client's"
        );
        look(&cache, EXAMPLE, asked(None), now);
        assert!(marked(EXAMPLE, RecordType::A));
        // A question for the alias itself is answered by it, and marks it.
        let link = b"\x04link\x07example\x03com\x00";
        assert!(cache.insert(Generation::INITIAL, alias(link, 10), Kept::UNCHECKED, now));
        let read = cache.lookup(&key(link), RecordType::CNAME, asked(None), now);
        assert!(matches!(read, LookupResult::Answer { .. }), "{read:?}");
        assert!(marked(link, RecordType::CNAME));

        // A failure of the type answers, and the alias beside it stays unmarked.
        assert!(cache.insert(Generation::INITIAL, alias(WWW, 10), Kept::UNCHECKED, now));
        assert!(fail(&cache, WWW, RecordType::A, 5, now));
        look(&cache, WWW, asked(None), now);
        assert!(
            !marked(WWW, RecordType::CNAME),
            "a failure stands for nobody"
        );

        // An alias alone: the reader of the chain marks it once the chain answers.
        assert!(cache.insert(Generation::INITIAL, alias(NONE, 10), Kept::UNCHECKED, now));
        assert!(matches!(
            look(&cache, NONE, asked(None), now),
            LookupResult::Alias(_)
        ));
        assert!(!marked(NONE, RecordType::CNAME));

        // An entry of the clock gate, for a reader that drops that state, and for one that keeps it.
        let gate = Validation::Indeterminate(tadoru_core::Undecided::Clock);
        let clock = b"\x05clock\x07example\x03com\x00";
        assert!(cache.insert(
            Generation::INITIAL,
            addresses(clock, 10, 1),
            gate.kept().unwrap(),
            now
        ));
        look(&cache, clock, asked(Some(gate)), now);
        assert!(!marked(clock, RecordType::A), "the reader drops it");
        look(&cache, clock, asked(Some(Validation::Secure)), now);
        assert!(
            marked(clock, RecordType::A),
            "a reader that drops another state"
        );
    }

    /// A cache with a stale window of a minute, and one of `shards` shards and `bytes`.
    fn snapshot_cache() -> Cache {
        stale_cache()
    }

    /// Fill a cache with a set, a NODATA, a denial of a name and an alias, all asked for.
    fn filled(cache: &Cache, now: Instant) {
        assert!(miss_then_insert(cache, addresses(EXAMPLE, 300, 2), now));
        cache.record(&key(EXAMPLE));
        assert!(deny_type(cache, EXAMPLE, RecordType::MX, 120, now));
        let gone = host(40);
        cache.record(&key(&gone));
        assert!(deny_name(cache, &gone, 200, now));
        let aliased = host(41);
        cache.record(&key(&aliased));
        assert!(cache.insert(
            Generation::INITIAL,
            alias(&aliased, 300),
            Kept::UNCHECKED,
            now
        ));
    }

    fn restore_into(bytes: &[u8]) -> (Cache, Restored) {
        let read = snapshot::decode(bytes).expect("a file this build wrote");
        let fresh = snapshot_cache();
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .expect("the clock is not behind");
        (fresh, restored)
    }

    fn moment(now: Instant) -> shard::Moment {
        shard::Moment {
            now,
            window: Duration::ZERO,
            tick: 1,
        }
    }

    /// A shard of `budget` bytes that stores filled until it was full, with names of `records`
    /// addresses. None of its names was
    /// asked for, so a newcomer asked for no more often beats no victim: it enters only where
    /// the shard has room for its whole price, and is refused where it has not. Which budgets
    /// leave how much room is not chosen, so a test sweeps the budgets.
    fn filled_shard(budget: usize, now: Instant, records: u8) -> shard::Shard {
        let mut shard = shard::Shard::new(budget);
        for n in 0..FILL {
            let wire = host(n);
            let incoming = shard::Incoming {
                key: key(&wire),
                set: kept(&addresses(&wire, 3_600, records)),
                hash: n as u64,
                ttl: Ttl::new(3_600).unwrap(),
                expires_at: now + Duration::from_secs(3_600),
                validation: tadoru_core::Validation::Unchecked,
            };
            let _ = shard.insert(incoming, moment(now));
        }
        shard
    }

    /// How many names the filling offers a shard. More than any budget of the sweeps holds.
    const FILL: usize = 120;

    /// The budgets of a sweep: a range wide enough to hold the room that a few names leave
    /// between them, at a step that is a good deal smaller than the tables of a name.
    fn budgets() -> impl Iterator<Item = usize> {
        (128_000..134_400).step_by(64)
    }

    /// The name that the newcomers of the sweeps are filed under.
    fn newcomer() -> Vec<u8> {
        host(5_000)
    }

    /// Whether a shard of `budget` bytes takes `sets`, all at one name, as stores do: the first
    /// through `insert`, which prices the name, and the rest beside it.
    fn stored_in(budget: usize, records: u8, sets: &[RecordSet], now: Instant) -> bool {
        let mut shard = filled_shard(budget, now, records);
        let mut filed = false;
        for (at, set) in sets.iter().enumerate() {
            let incoming = shard::Incoming {
                key: key(&newcomer()),
                set: set.clone(),
                hash: 5_000,
                ttl: Ttl::new(3_600).unwrap(),
                expires_at: now + Duration::from_secs(3_600),
                validation: tadoru_core::Validation::Unchecked,
            };
            let taken = shard.insert(incoming, moment(now));
            if at == 0 {
                filed = taken;
            }
        }
        filed
    }

    /// Whether the same shard takes `sets`, all at one name, as a restore brings them back.
    fn restored_in(budget: usize, records: u8, sets: &[RecordSet], now: Instant) -> bool {
        let mut shard = filled_shard(budget, now, records);
        let values = sets
            .iter()
            .map(|set| {
                (
                    Some(set.rtype()),
                    Value::Positive(Arc::new(set.clone())),
                    Ttl::new(3_600).unwrap(),
                    now + Duration::from_secs(3_600),
                    tadoru_core::Validation::Unchecked,
                )
            })
            .collect();
        shard.restore(key(&newcomer()), 5_000, values, moment(now), 1)
    }

    /// The set as a shard keeps it. A clone owns exactly its records, and the set a test built can
    /// own spare room, so the sizes of the tests below are those of the clone, which both paths
    /// hand the shard.
    fn kept(set: &RecordSet) -> RecordSet {
        set.clone()
    }

    /// A restore prices a name as a store does. Where a shard has room for the bytes of a name
    /// and not for its tables, a store refuses the name, and so must a restore. A price of the
    /// values alone leaves the tables out, and the restore then takes a name that the shard pays
    /// for by evicting another.
    ///
    /// Held for sets of one, four and twenty addresses over a sweep of budgets: at each, the same
    /// shard is offered the set by a store and by a restore, and both answer alike. The sweep
    /// must reach budgets that leave room for the values and none for the tables, or the
    /// comparison would hold whatever the restore priced.
    #[test]
    fn a_restored_name_costs_what_a_stored_one_costs() {
        let now = Instant::now();
        let wire = newcomer();
        for records in [1, 4, 20] {
            let set = [addresses(&wire, 3_600, records)];
            let own = kept(&set[0]).shared_heap_size() + key(&wire).heap_size();
            let mut between = 0;
            for budget in budgets() {
                let by_store = stored_in(budget, records.max(4), &set, now);
                let by_restore = restored_in(budget, records.max(4), &set, now);
                assert_eq!(
                    by_restore, by_store,
                    "a set of {records} addresses at a budget of {budget}: a store answers \
                     {by_store}, a restore {by_restore}"
                );
                // A budget where the bytes of the values alone would have been admitted, and the
                // price with the tables is not: the only budgets that can tell the two apart.
                let shard = filled_shard(budget, now, records.max(4));
                if !by_store && shard.has_room_for(own) {
                    between += 1;
                }
            }
            assert!(
                between > 0,
                "no budget of the sweep leaves room for the {own} bytes of {records} addresses \
                 and none for their tables, so it cannot tell a price with tables from one without"
            );
        }
    }

    /// The types of the names that a restore brings back whole, fifteen of them.
    const KINDS: [RecordType; 15] = [
        RecordType::A,
        RecordType::AAAA,
        RecordType::NS,
        RecordType::MX,
        RecordType::PTR,
        RecordType::TXT,
        RecordType::SRV,
        RecordType::NAPTR,
        RecordType::DS,
        RecordType::SSHFP,
        RecordType::DNSKEY,
        RecordType::TLSA,
        RecordType::SVCB,
        RecordType::HTTPS,
        RecordType::CAA,
    ];

    /// The values a restore brings back for a name that holds `count` types, each a NODATA.
    fn denials_of(count: usize, now: Instant) -> Vec<RestoredValue> {
        KINDS[..count]
            .iter()
            .map(|rtype| {
                (
                    Some(*rtype),
                    Value::NoRecordsOfThisType(Box::new(Denial::new(soa()))),
                    Ttl::new(3_600).unwrap(),
                    now + Duration::from_secs(3_600),
                    tadoru_core::Validation::Unchecked,
                )
            })
            .collect()
    }

    type RestoredValue = (
        Option<RecordType>,
        Value,
        Ttl,
        Instant,
        tadoru_core::Validation,
    );

    /// A restore brings several types at once, which no store does, so the table of types of the
    /// name grows from three slots to as many as it needs. The price counts the table as it will
    /// stand. A name of four, eight and fifteen types is offered to a shard that stores filled,
    /// at each budget of a sweep. Where the restore takes it, the name is one more in the shard,
    /// nobody was evicted for it, and the shard is inside its budget. Where it refuses, nobody was
    /// evicted either. With the table priced at three slots whatever the types, the restore
    /// takes names that the shard pays for by evicting others.
    #[test]
    fn a_restored_name_of_many_types_is_priced_at_its_table() {
        let now = Instant::now();
        for count in [4, 8, 15] {
            let (mut taken, mut refused) = (0, 0);
            // Fillers of about twice the price of the name, and a sweep of budgets over one
            // filler, so that the room left runs through the price of the name. Sixty fillers
            // fit, a count at which the map of names has a slot left.
            let size: usize = denials_of(count, now)
                .iter()
                .map(|(_, value, ..)| value.heap_size())
                .sum();
            let price = size + shard::type_table(count) + 1_200;
            let records = u8::try_from(2 * price / 136).unwrap();
            let filler = 136 * usize::from(records) + 900;
            let wire = newcomer();
            for budget in (60 * filler..61 * filler).step_by(filler / 100) {
                let mut shard = filled_shard(budget, now, records);
                let (names, accounted) = (shard.len(), shard.accounted_bytes());
                let by_restore =
                    shard.restore(key(&wire), 5_000, denials_of(count, now), moment(now), 1);
                match by_restore {
                    true => {
                        taken += 1;
                        assert_eq!(
                            shard.len(),
                            names + 1,
                            "{count} types at a budget of {budget}: the restore took the name and \
                             evicted another, with {accounted} bytes held"
                        );
                        assert!(
                            shard.accounted_bytes() <= budget,
                            "{count} types at a budget of {budget}: the shard holds {} bytes",
                            shard.accounted_bytes()
                        );
                    }
                    false => {
                        refused += 1;
                        assert_eq!(
                            shard.len(),
                            names,
                            "{count} types at a budget of {budget}: the restore refused the name \
                             and evicted another"
                        );
                    }
                }
            }
            assert!(
                taken > 0 && refused > 0,
                "{count} types: the sweep took {taken} and refused {refused}"
            );
        }
    }

    /// The size limit reads the entry and its key as they stand after the write, and a restore
    /// reads the same before it. A name that holds a failure and nothing else keeps it, because it
    /// is newer than the file, so a restore that would push the name over the limit must refuse it
    /// before anything changes, and one that fits must not be refused. At each budget of a sweep
    /// across the limit, the restore takes the name exactly when the name measures within a
    /// sixteenth of the shard, and a refusal leaves the name with its failure in place.
    #[test]
    fn a_restore_reads_the_size_limit_as_the_write_does() {
        let now = Instant::now();
        for count in [1, 4, 8, 15] {
            let wire = newcomer();
            let failing = |budget: usize| {
                let mut shard = shard::Shard::new(budget);
                let failure = shard::Failure {
                    key: key(&wire),
                    hash: 5_000,
                    rtype: RecordType::A,
                    value: Value::Failed,
                    validation: tadoru_core::Validation::Unchecked,
                    ttl: Ttl::new(60).unwrap(),
                    expires_at: now + Duration::from_secs(60),
                };
                assert!(shard.fail(failure, moment(now)));
                shard
            };
            // What the name measures after the restore, with the key: read where the limit does
            // not bind.
            let mut roomy = failing(32_000_000);
            assert!(roomy.restore(key(&wire), 5_000, denials_of(count, now), moment(now), 1));
            let measure = roomy.entry_bytes();
            let (mut taken, mut refused) = (0, 0);
            for budget in (measure * 16 - 2_048..measure * 16 + 2_048).step_by(8) {
                let mut shard = failing(budget);
                let by_restore =
                    shard.restore(key(&wire), 5_000, denials_of(count, now), moment(now), 1);
                assert_eq!(
                    by_restore,
                    measure <= budget / 16,
                    "{count} types at a budget of {budget}, a name of {measure} bytes against \
                     a limit of {}",
                    budget / 16
                );
                assert_eq!(
                    shard.len(),
                    1,
                    "{count} types at a budget of {budget}: the name left the shard"
                );
                if by_restore {
                    taken += 1;
                } else {
                    refused += 1;
                }
            }
            assert!(
                taken > 0 && refused > 0,
                "{count} types: the sweep took {taken} and refused {refused}"
            );
        }
    }

    /// A fresh name is measured by the shape it is stored in, not by a type table it may not
    /// own. A set, a NODATA of one type, a denial of the whole name and a failure are each
    /// offered to an empty shard whose limit is a sixteenth of its budget, at each budget of a
    /// sweep across the measure of the name. The shard takes the name exactly when the entry and
    /// its key measure within the limit, the measure it reads after the write. A denial of the
    /// whole name has no table of types and a failure has a list, so a price that charged each
    /// one the table of a set refused names that fit.
    #[test]
    fn a_fresh_name_is_measured_by_its_shape_at_the_limit() {
        let now = Instant::now();
        let wire = newcomer();
        let offer = |shape: usize, shard: &mut shard::Shard| -> bool {
            let ttl = Ttl::new(300).unwrap();
            let expires_at = now + Duration::from_secs(300);
            let validation = tadoru_core::Validation::Unchecked;
            match shape {
                0 => shard.insert(
                    shard::Incoming {
                        key: key(&wire),
                        set: addresses(&wire, 300, 3),
                        hash: 1,
                        ttl,
                        expires_at,
                        validation,
                    },
                    moment(now),
                ),
                1 | 2 => shard.deny(
                    shard::Denied {
                        key: key(&wire),
                        hash: 1,
                        rtype: (shape == 1).then_some(RecordType::MX),
                        denial: Denial::new(soa()),
                        ttl,
                        expires_at,
                        validation,
                    },
                    moment(now),
                ),
                _ => shard.fail(
                    shard::Failure {
                        key: key(&wire),
                        hash: 1,
                        rtype: RecordType::A,
                        value: Value::Failed,
                        validation,
                        ttl,
                        expires_at,
                    },
                    moment(now),
                ),
            }
        };
        let shapes = ["a set", "a NODATA", "a denial of the name", "a failure"];
        for (shape, label) in shapes.into_iter().enumerate() {
            let mut roomy = shard::Shard::new(32_000_000);
            assert!(
                offer(shape, &mut roomy),
                "{label} was refused by a roomy shard"
            );
            let measure = roomy.entry_bytes();
            let (mut taken, mut refused) = (0, 0);
            for budget in (measure * 16 - 1_024..measure * 16 + 1_024).step_by(4) {
                let mut shard = shard::Shard::new(budget);
                let by_store = offer(shape, &mut shard);
                assert_eq!(
                    by_store,
                    measure <= budget / 16,
                    "{label} at a budget of {budget}, a name of {measure} bytes against a limit of \
                     {}",
                    budget / 16
                );
                if by_store {
                    taken += 1;
                } else {
                    refused += 1;
                }
            }
            assert!(
                taken > 0 && refused > 0,
                "{label}: the sweep took {taken} and refused {refused}"
            );
        }
    }

    /// A newcomer that needs two places cleared is judged against both before either is
    /// evicted. The shard holds eighty names, one asked for once and the rest nine times, with room
    /// for the newcomer only once two of them are gone. The newcomer is asked for three times, so
    /// it beats the cold name and loses to the next. It is refused, and the cold name stays. A
    /// newcomer asked for ten times beats both and takes two places, which shows that the setup
    /// needs two victims. Evicting each victim as it lost to the newcomer lost the cold name for a
    /// newcomer that was then refused.
    #[test]
    fn a_newcomer_that_loses_to_a_second_victim_evicts_nobody() {
        const RESIDENTS: usize = 80;
        let now = Instant::now();
        let hash_of = |n: usize| (n as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let newcomer_wire = newcomer();
        let incoming = |wire: &[u8], set: RecordSet, hash: u64| shard::Incoming {
            key: key(wire),
            set,
            hash,
            ttl: Ttl::new(3_600).unwrap(),
            expires_at: now + Duration::from_secs(3_600),
            validation: tadoru_core::Validation::Unchecked,
        };
        // The residents, with resident 0 asked for once and the rest nine times.
        let stocked = |budget: usize| {
            let mut shard = shard::Shard::new(budget);
            for n in 0..RESIDENTS {
                let wire = host(n);
                for _ in 0..if n == 0 { 1 } else { 9 } {
                    shard.record(hash_of(n));
                }
                let set = kept(&addresses(&wire, 3_600, 4));
                assert!(
                    shard.insert(incoming(&wire, set, hash_of(n)), moment(now)),
                    "resident {n} was refused at a budget of {budget}"
                );
            }
            shard
        };
        // A newcomer of three times a resident, and a budget that leaves room for one and a half
        // residents beyond what the shard holds. The sketch grows with the budget, so the budget
        // is found by repeating until it settles.
        let mut budget = 400_000;
        let (mut cost, mut set) = (0, addresses(&newcomer_wire, 3_600, 1));
        for _ in 0..8 {
            let shard = stocked(budget);
            let resident = shard.entry_bytes() / RESIDENTS;
            for records in 1..=u8::MAX {
                set = kept(&addresses(&newcomer_wire, 3_600, records));
                cost = shard.pricing(&key(&newcomer_wire), &set).cost;
                if cost >= 3 * resident {
                    break;
                }
            }
            budget = shard.accounted_bytes() + cost - resident * 3 / 2;
        }
        let verdicts = |asked: usize| {
            let mut shard = stocked(budget);
            let resident = shard.entry_bytes() / RESIDENTS;
            let room = budget - shard.accounted_bytes();
            assert!(
                room + resident < cost && cost <= room + 2 * resident - resident / 4,
                "the budget {budget} does not leave room for exactly two evictions: {room} bytes \
                 of room for {cost}, with residents of {resident}"
            );
            for _ in 0..asked {
                shard.record(5_000);
            }
            assert_eq!(shard.times_asked(hash_of(0)), 1, "the cold name counts one");
            let tick = (1..500)
                .find(|tick| shard.coldest_at(*tick).is_some_and(|k| *k == key(&host(0))))
                .expect("a tick at which the cold name is drawn");
            let at = shard::Moment {
                now,
                window: Duration::ZERO,
                tick,
            };
            let taken = shard.insert(incoming(&newcomer_wire, set.clone(), 5_000), at);
            (taken, shard.len(), shard.holds_data(&key(&host(0))))
        };
        assert_eq!(
            verdicts(3),
            (false, RESIDENTS, true),
            "a newcomer asked for 3 times: taken or not, the names left, and whether the cold \
             name stayed"
        );
        assert_eq!(
            verdicts(10),
            (true, RESIDENTS - 1, false),
            "a newcomer asked for 10 times takes the place of two names"
        );
    }

    /// A name that stores let grow to the limit, one type at a time, comes back from a snapshot
    /// at the same budget. The limit reads the same measure of the entry before a restore as
    /// after a store, so the file never holds a name that this build then refuses.
    #[test]
    fn a_name_stored_up_to_the_limit_is_restored() {
        let now = Instant::now();
        let wire = host(1);
        let cache = || {
            Cache::with_shards(
                1,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::MIN_SHARD_BYTES,
            )
        };
        // Addresses of the IPv6 kind, `count` of them.
        let more = |count: u16| {
            let records = (0..count)
                .map(|n| {
                    let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n);
                    Record::new(
                        name(&wire),
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::Aaaa(address),
                    )
                })
                .collect();
            RecordSet::new(records).expect("a set of IPv6 addresses")
        };
        // The largest second set that the name takes beside the first.
        let mut largest = None;
        for count in 1..200 {
            let full = cache();
            assert!(miss_then_insert(&full, addresses(&wire, 300, 3), now));
            full.record(&key(&wire));
            match full.insert(Generation::INITIAL, more(count), Kept::UNCHECKED, now) {
                true => largest = Some((count, full)),
                false => break,
            }
        }
        let (count, full) = largest.expect("the name takes a second set");
        assert!(
            count > 1 && count < 199,
            "the sweep did not reach the limit: {count}"
        );
        let bytes = full.write_snapshot(
            Generation::INITIAL,
            &[],
            b"identity".to_vec(),
            Vec::new(),
            None,
        );
        let read = snapshot::decode(&bytes).expect("a file this build wrote");
        let fresh = cache();
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .expect("the clock is not behind");
        assert_eq!(restored.filed, 1, "{restored:?}");
        assert!(fresh.get(&key(&wire), RecordType::A, now).is_some());
        assert!(fresh.get(&key(&wire), RecordType::AAAA, now).is_some());
    }

    /// A name of several types costs its values and its tables once. At every budget of the
    /// sweep, a shard that takes a set a little larger than the values of the types together also
    /// takes the types, and one that takes the types also takes a set a little smaller. A price
    /// without the tables falls below the smaller set, and a price with the tables once for each
    /// type rises above the larger.
    #[test]
    fn a_restored_name_of_many_types_pays_its_tables_once() {
        let now = Instant::now();
        let wire = newcomer();
        let types = [
            addresses(&wire, 3_600, 3),
            filler(&wire, RecordType::AAAA),
            filler(&wire, RecordType::MX),
        ];
        let values: usize = types.iter().map(|set| kept(set).shared_heap_size()).sum();
        // Sets of addresses on either side of the bytes of the types together.
        let size = |records| kept(&addresses(&wire, 3_600, records)).shared_heap_size();
        let below = (1..=u8::MAX).rev().find(|n| size(*n) < values).unwrap();
        assert!(
            size(below + 1) >= values,
            "the sets do not bracket {values}"
        );
        let smaller = [addresses(&wire, 3_600, below)];
        let larger = [addresses(&wire, 3_600, below + 1)];
        let (mut taken_larger, mut taken_smaller) = (0, 0);
        for budget in budgets() {
            let (small, many, large) = (
                stored_in(budget, 2 * below, &smaller, now),
                restored_in(budget, 2 * below, &types, now),
                stored_in(budget, 2 * below, &larger, now),
            );
            assert!(
                !large || many,
                "at a budget of {budget} a store takes a set of {} bytes and a restore refuses \
                 the types of {values}: the restore prices them too high",
                size(below + 1)
            );
            assert!(
                !many || small,
                "at a budget of {budget} a restore takes the types of {values} bytes and a store \
                 refuses a set of {}: the restore prices them too low",
                size(below)
            );
            taken_larger += usize::from(large);
            taken_smaller += usize::from(small);
        }
        let swept = budgets().count();
        assert!(
            0 < taken_larger && taken_smaller < swept,
            "the sweep reaches no refusal and no admission ({taken_smaller}, {taken_larger} of \
             {swept})"
        );
    }

    /// Version 1 of the snapshot has no place for the records that prove a denial. A denial that
    /// carries them stays out of the file, rather than coming back without its proof.
    #[test]
    fn a_denial_with_evidence_stays_out_of_the_snapshot() {
        let cache = snapshot_cache();
        let now = Instant::now();
        let nsec = RecordSet::new(vec![Record::new(
            name(EXAMPLE),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name(&host(9)),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        )])
        .unwrap();
        let evidence = tadoru_core::Evidence::new(vec![nsec], vec![]).unwrap();
        let mut proved = negative(EXAMPLE, Some(RecordType::MX), 120);
        proved.denial = proved.denial.with_evidence(evidence).unwrap();
        cache.record(&key(EXAMPLE));
        assert!(cache.deny(Generation::INITIAL, &proved, Kept::UNCHECKED, now));
        let gone = host(40);
        cache.record(&key(&gone));
        assert!(deny_name(&cache, &gone, 200, now));

        let bytes = cache.write_snapshot(
            Generation::INITIAL,
            &[],
            b"identity".to_vec(),
            Vec::new(),
            None,
        );
        let (_, restored) = restore_into(&bytes);
        assert_eq!(restored.filed, 1, "the bare denial alone: {restored:?}");
    }

    /// Version 1 of the snapshot has no place for the proof of a wildcard either. A set that
    /// carries one stays out of the file, and the memory still gives it with its proof.
    #[test]
    fn a_set_with_a_proof_stays_out_of_the_snapshot() {
        let cache = snapshot_cache();
        let now = Instant::now();
        let nsec = RecordSet::new(vec![Record::new(
            name(&host(8)),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name(&host(9)),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        )])
        .unwrap();
        let proof = tadoru_core::Evidence::new(vec![nsec], vec![]).unwrap();
        let proved = addresses(EXAMPLE, 300, 1).with_proof(proof.clone());
        assert!(miss_then_insert(&cache, proved, now));
        cache.record(&key(EXAMPLE));
        let other = host(40);
        assert!(miss_then_insert(&cache, addresses(&other, 300, 1), now));
        cache.record(&key(&other));
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("the set is held");
        let Value::Positive(set) = hit.value else {
            panic!("a set")
        };
        assert_eq!(set.proof(), Some(&proof), "the memory keeps the proof");

        let bytes = cache.write_snapshot(
            Generation::INITIAL,
            &[],
            b"identity".to_vec(),
            Vec::new(),
            None,
        );
        let (_, restored) = restore_into(&bytes);
        assert_eq!(
            restored.filed, 1,
            "the set with no proof alone: {restored:?}"
        );
    }

    /// Every kind of value survives a write and a restore, with the time it had left, and the name
    /// keeps the admission count it earned.
    ///
    /// The set of addresses is a hundred seconds older in the file than when it was stored, so it
    /// has 200 seconds of its 300 left, and a restore that gave it its whole lifetime again would
    /// show. Its expiry is moved in the decoded snapshot, in seconds of the wall clock, so no
    /// `Instant` goes back before the boot of the machine, and the other entries keep their time.
    /// What is left is bounded by the time the test took, in whole seconds rounded up, not by a
    /// fixed two seconds. Two seconds of rounding stay on top of it, because the file holds whole
    /// seconds of the wall clock and the answer whole seconds of what is left. A loaded machine took
    /// part of a second between the store and the read, and the fixed bound refused that about one
    /// run in ten.
    #[test]
    fn a_snapshot_restores_every_kind_of_value() {
        let cache = snapshot_cache();
        let now = Instant::now();
        filled(&cache, now);
        let bytes = cache.write_snapshot(
            Generation::INITIAL,
            &[],
            b"identity".to_vec(),
            Vec::new(),
            None,
        );
        let mut read = snapshot::decode(&bytes).expect("a file this build wrote");
        let addresses = read
            .blocks
            .iter_mut()
            .filter(|block| block.name == name(EXAMPLE))
            .flat_map(|block| block.values.iter_mut())
            .find(|saved| {
                matches!(&saved.held, snapshot::Held::Records(set) if set.rtype() == RecordType::A)
            })
            .expect("the set of addresses is in the file");
        addresses.expires -= 100;
        let fresh = snapshot_cache();
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .expect("the clock is not behind");
        assert_eq!(restored.filed, 3, "{restored:?}");
        let later = Instant::now();
        let a = fresh
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("the set");
        // In whole seconds, rounded up from the whole duration: the part of a second the test
        // took is lost as well.
        let elapsed = later.duration_since(now);
        let taken = elapsed.as_secs() + u64::from(elapsed.subsec_nanos() > 0);
        let taken = u32::try_from(taken).unwrap_or(u32::MAX);
        let left = a.ttl.seconds();
        assert!(a.set().is_some(), "{a:?}");
        assert!(
            left <= 200 && left >= 198u32.saturating_sub(taken),
            "{left} seconds left of the 200 a set of 300 aged a hundred seconds has, {taken} \
             seconds after the snapshot: {a:?}"
        );
        let mx = fresh
            .get(&key(EXAMPLE), RecordType::MX, later)
            .expect("the NODATA");
        assert!(matches!(mx.value, Value::NoRecordsOfThisType(_)));
        let gone = fresh
            .get(&key(&host(40)), RecordType::A, later)
            .expect("the denial");
        assert!(matches!(gone.value, Value::NameDoesNotExist(_)));
        assert!(
            fresh
                .get(&key(&host(41)), RecordType::CNAME, later)
                .is_some()
        );
        assert_eq!(
            fresh.times_asked(&key(EXAMPLE)),
            cache.times_asked(&key(EXAMPLE)),
            "the admission count came back"
        );
    }

    /// A failure, an older generation and a value past the window stay out of the file.
    #[test]
    fn failures_old_generations_and_dead_values_are_not_written() {
        let cache = snapshot_cache();
        let now = Instant::now();
        assert!(fail(&cache, EXAMPLE, RecordType::A, 30, now));
        assert!(cache.insert(
            Generation::new(9),
            addresses(&host(1), 300, 1),
            Kept::UNCHECKED,
            now
        ));
        let read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .expect("a file");
        assert!(read.blocks.is_empty(), "{read:?}");
    }

    /// A name that holds data is left alone, and a name that holds failures alone takes the file's
    /// data beside them, which then stands behind the failure as the stale answer.
    #[test]
    fn a_restore_leaves_data_alone_and_files_beside_a_failure() {
        let cache = snapshot_cache();
        let now = Instant::now();
        filled(&cache, now);
        let read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .expect("a file");

        let fresh = snapshot_cache();
        assert!(miss_then_insert(&fresh, addresses(EXAMPLE, 60, 1), now));
        assert!(fail(&fresh, &host(40), RecordType::A, 30, now));
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .unwrap();
        assert_eq!(restored.kept, 1, "{restored:?}");
        let a = fresh
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("the newer set");
        assert_eq!(a.stored.seconds(), 60, "the answer after the start stayed");
        let held = fresh
            .get(&key(&host(40)), RecordType::A, now)
            .expect("the failure");
        assert!(
            matches!(held.value, Value::Failed),
            "the newer failure stays"
        );
        assert!(
            fresh.shards[0].read().unwrap().holds_data(&key(&host(40))),
            "the file's denial stands behind it"
        );
    }

    /// A value past its time to live keeps its place in the stale window, and one past the window
    /// is skipped and counted.
    #[test]
    fn a_restore_keeps_the_stale_window() {
        let cache = snapshot_cache();
        let now = Instant::now();
        let mut read = snapshot::decode(&{
            assert!(miss_then_insert(&cache, addresses(EXAMPLE, 300, 1), now));
            cache.write_snapshot(Generation::INITIAL, &[], Vec::new(), Vec::new(), None)
        })
        .unwrap();
        // Expired twenty seconds ago, inside the minute of the window; and a second name past it.
        let mut dead = read.blocks[0].clone();
        dead.name = name(&host(7));
        dead.values[0].held = snapshot::Held::Records(addresses(&host(7), 300, 1).into());
        read.blocks[0].values[0].expires = read.written - 20;
        dead.values[0].expires = read.written - 120;
        read.blocks.push(dead);

        let fresh = snapshot_cache();
        let restored = fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .unwrap();
        assert_eq!((restored.filed, restored.expired), (1, 1), "{restored:?}");
        let later = Instant::now();
        assert!(fresh.get(&key(EXAMPLE), RecordType::A, later).is_none());
        let stale = fresh
            .get_or_stale(&key(EXAMPLE), RecordType::A, later, WALL)
            .expect("the stale answer");
        assert_eq!(stale.freshness, Freshness::Stale);
        // The window ends where it ended before the stop: a minute after the expiry, which was
        // twenty seconds before the load. Found by review.
        let gone = later + Duration::from_secs(41);
        assert!(
            fresh
                .get_or_stale(&key(EXAMPLE), RecordType::A, gone, WALL)
                .is_none()
        );
        let inside = later + Duration::from_secs(38);
        assert!(
            fresh
                .get_or_stale(&key(EXAMPLE), RecordType::A, inside, WALL)
                .is_some()
        );
    }

    /// A clock that reads earlier than the write refuses the whole file.
    #[test]
    fn a_clock_behind_the_write_refuses_the_file() {
        let cache = snapshot_cache();
        let mut read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .unwrap();
        read.written += 3_600;
        assert_eq!(
            snapshot_cache().restore(read, Generation::INITIAL, &[], || true),
            Err(RestoreRefusal::ClockBehind)
        );
    }

    /// The running ceiling caps a restored entry, and the running floor does not raise one.
    #[test]
    fn the_running_maximum_caps_a_restored_entry() {
        let cache = snapshot_cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 3_000, 1), now));
        let read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .unwrap();
        let on = StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        let fresh = Cache::with_shards(
            1,
            TtlLimits {
                minimum: Ttl::new(5_000).unwrap(),
                maximum: Ttl::new(600).unwrap(),
                ..TtlLimits::default()
            },
            on,
            Cache::DEFAULT_BYTES,
        );
        fresh
            .restore(read, Generation::INITIAL, &[], || true)
            .unwrap();
        let hit = fresh
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("restored");
        assert!(
            hit.ttl.seconds() <= 600 && hit.stored.seconds() == 600,
            "{hit:?}"
        );
        // The expiry was capped, not only the time a hit reports. Found by review.
        let past = Instant::now() + Duration::from_secs(601);
        assert!(fresh.get(&key(EXAMPLE), RecordType::A, past).is_none());
    }

    /// A block the cache could not hold is refused by the restore too, where a snapshot was built
    /// by hand rather than decoded. Found by review.
    #[test]
    fn a_restore_refuses_a_block_the_cache_could_not_hold() {
        let cache = snapshot_cache();
        let now = Instant::now();
        filled(&cache, now);
        let mut read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .unwrap();
        let denial = read
            .blocks
            .iter()
            .flat_map(|block| &block.values)
            .find(|saved| matches!(saved.held, snapshot::Held::NoName { .. }))
            .cloned()
            .unwrap();
        let with_a_set = read
            .blocks
            .iter_mut()
            .find(|block| block.name == name(EXAMPLE))
            .unwrap();
        with_a_set.values.push(denial);
        let restored = snapshot_cache()
            .restore(read, Generation::INITIAL, &[], || true)
            .unwrap();
        assert_eq!(restored.not_admitted, 1, "{restored:?}");
    }

    /// The snapshot skips a denial with no SOA, and writes the rest as before. The denials with
    /// their SOA come back with it, with their state and their lifetime, and a set beside a bare
    /// NODATA comes back alone.
    #[test]
    fn the_snapshot_skips_a_denial_with_no_soa() {
        let on = StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        let cache = Cache::with_shards(1, bare_limits(200), on, Cache::DEFAULT_BYTES);
        let now = Instant::now();
        let (nodata, gone, lost, beside) = (host(50), host(51), host(52), host(53));
        let insecure = Validation::Insecure(tadoru_core::Unsigned::Proved);
        assert!(cache.deny(
            Generation::INITIAL,
            &negative(&nodata, Some(RecordType::MX), 120),
            insecure.kept().unwrap(),
            now,
        ));
        assert!(deny_name(&cache, &gone, 200, now));
        assert!(deny_bare(&cache, &lost, None, now));
        assert!(miss_then_insert(&cache, addresses(&beside, 300, 1), now));
        assert!(deny_bare(&cache, &beside, Some(RecordType::MX), now));

        let bytes = cache.write_snapshot(Generation::INITIAL, &[], Vec::new(), Vec::new(), None);
        let read = snapshot::decode(&bytes).expect("a file this build wrote");
        let held = |wire: &[u8]| -> Vec<snapshot::Held> {
            read.blocks
                .iter()
                .find(|block| block.name == name(wire))
                .map(|block| {
                    block
                        .values
                        .iter()
                        .map(|saved| saved.held.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(read.blocks.len(), 3, "{read:?}");
        assert!(
            held(&lost).is_empty(),
            "a bare denial of the name was written"
        );
        assert_eq!(
            held(&beside),
            [snapshot::Held::Records(addresses(&beside, 300, 1).into())]
        );
        assert_eq!(
            held(&nodata),
            [snapshot::Held::NoRecords {
                rtype: RecordType::MX,
                soa: soa(),
            }]
        );
        assert_eq!(held(&gone), [snapshot::Held::NoName { soa: soa() }]);

        let (fresh, _) = restore_into(&bytes);
        let now = Instant::now();
        let hit = fresh
            .get(&key(&nodata), RecordType::MX, now)
            .expect("the NODATA");
        assert!(
            matches!(&hit.value, Value::NoRecordsOfThisType(denial) if denial.soa == Some(soa())),
            "{hit:?}"
        );
        assert_eq!(hit.validation, insecure);
        assert!(
            hit.stored.seconds() == 120 && hit.ttl.seconds() <= 120,
            "{hit:?}"
        );
        let hit = fresh
            .denial(&key(&gone), now)
            .expect("the denial of the name");
        assert!(
            matches!(&hit.value, Value::NameDoesNotExist(denial) if denial.soa == Some(soa())),
            "{hit:?}"
        );
        assert_eq!(hit.validation, Validation::Unchecked);
        assert!(
            hit.stored.seconds() == 200 && hit.ttl.seconds() <= 200,
            "{hit:?}"
        );
        assert!(fresh.denial(&key(&lost), now).is_none());
        assert!(fresh.get(&key(&lost), RecordType::A, now).is_none());
        let hit = fresh
            .get(&key(&beside), RecordType::A, now)
            .expect("the set beside");
        assert_eq!(hit.set(), Some(&addresses(&beside, 300, 1)));
        assert!(fresh.get(&key(&beside), RecordType::MX, now).is_none());
    }

    /// A flush stops the restore, and the rest is counted as flushed.
    #[test]
    fn a_flush_stops_the_restore() {
        let cache = snapshot_cache();
        let now = Instant::now();
        filled(&cache, now);
        let read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            None,
        ))
        .unwrap();
        let mut left = 1;
        let restored = snapshot_cache()
            .restore(read, Generation::INITIAL, &[], || {
                let going = left > 0;
                left -= 1;
                going
            })
            .unwrap();
        assert_eq!((restored.filed, restored.flushed), (1, 2), "{restored:?}");
    }

    /// What arrived before `store_names` came on stays out of the file.
    #[test]
    fn what_arrived_before_store_names_came_on_is_not_written() {
        let cache = snapshot_cache();
        let now = Instant::now();
        assert!(miss_then_insert(&cache, addresses(EXAMPLE, 300, 1), now));
        let read = snapshot::decode(&cache.write_snapshot(
            Generation::INITIAL,
            &[],
            Vec::new(),
            Vec::new(),
            Some(Instant::now() + Duration::from_secs(1)),
        ))
        .unwrap();
        assert!(read.blocks.is_empty());
    }

    /// The limit is four times the budget the cache runs with, and a cache full of its smallest
    /// entries writes a file under half of it.
    #[test]
    fn a_full_cache_of_small_entries_fits_under_half_the_limit() {
        let cache = Cache::with_shards(
            2,
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::MIN_SHARD_BYTES,
        );
        assert_eq!(
            cache.snapshot_limit(),
            4 * 2 * Cache::MIN_SHARD_BYTES as u64
        );
        let now = Instant::now();
        for n in 0..4_000 {
            let wire = host(n);
            miss_then_insert(&cache, addresses(&wire, 300, 1), now);
        }
        let bytes = cache.write_snapshot(Generation::INITIAL, &[], Vec::new(), Vec::new(), None);
        assert!(
            (bytes.len() as u64) < cache.snapshot_limit() / 2,
            "{} bytes against a limit of {}",
            bytes.len(),
            cache.snapshot_limit()
        );
    }

    /// How long a write of a full cache of the default size takes, and the longest one shard's read
    /// lock is held, for the benchmark record. Ignored, because it fills 64 mebibytes:
    /// `cargo test --release -p cache --lib -- --ignored --nocapture measure`.
    #[test]
    #[ignore]
    fn measure_a_full_snapshot() {
        let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        let now = Instant::now();
        let mut n = 0;
        while cache.accounted_bytes() < Cache::DEFAULT_BYTES * 9 / 10 && n < 2_000_000 {
            miss_then_insert(&cache, addresses(&host(n), 300, 2), now);
            n += 1;
        }
        let started = Instant::now();
        let bytes = cache.write_snapshot(Generation::INITIAL, &[], Vec::new(), Vec::new(), None);
        let whole = started.elapsed();
        let mut longest = Duration::ZERO;
        for shard in &cache.shards {
            let held = Instant::now();
            let lock = shard.read().unwrap();
            let mut blocks = Vec::new();
            lock.blocks(
                Generation::INITIAL,
                &[],
                &mut blocks,
                |_, entry| {
                    entry.value.heap_size();
                    None
                },
                0,
            );
            drop(lock);
            longest = longest.max(held.elapsed());
        }
        println!(
            "MEASURE names={} accounted={} file={} write={:?} shards={} longest_walk={:?}",
            cache.len(),
            cache.accounted_bytes(),
            bytes.len(),
            whole,
            cache.shards.len(),
            longest
        );
    }

    /// How long a browse and a flush of everything hold each shard's lock at 200,000 names, for the
    /// benchmark record. Every name sits under `example.com`, so a browse of it counts 200,000
    /// labels, which is the most a browse can do. Ignored, because it fills about 200 mebibytes:
    /// `cargo test --release -p cache --lib -- --ignored --nocapture measure`.
    #[test]
    #[ignore]
    fn measure_a_browse_and_a_flush() {
        const NAMES: usize = 200_000;
        let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, 512 * 1024 * 1024);
        let now = Instant::now();
        let fill = |cache: &Cache| {
            for n in 0..NAMES {
                miss_then_insert(cache, addresses(&host(n), 300, 2), now);
            }
        };
        fill(&cache);
        let parent = name(b"\x07example\x03com\x00");
        let window = cache.stale_limits().span();
        // The whole body `Cache::survey` runs under one shard's read lock.
        let mut below = tadoru_core::cached::BelowNames::new();
        let longest_browse = cache
            .shards
            .iter()
            .map(|shard| {
                let held = Instant::now();
                let lock = reading(shard);
                let shown = Shown::new(&[Partition::from(Generation::INITIAL)]);
                lock.count_below(&parent, &shown, now, window, &mut below);
                let _ = lock.generations(&shown);
                let _ = lock.accounted_bytes();
                drop(lock);
                held.elapsed()
            })
            .max()
            .unwrap_or_default();
        let started = Instant::now();
        let mut below = tadoru_core::cached::BelowNames::new();
        cache.survey(&parent, Generation::INITIAL, now, Some(&mut below));
        let whole_browse = started.elapsed();
        // The same browse with the shared part and the most stubs a revision holds shown.
        let mut parts = vec![Partition::from(Generation::INITIAL)];
        for n in 0..32 {
            parts.push(Partition::in_stub(Generation::INITIAL, name(&host(n))).at_epoch(3));
        }
        let shown = Shown::new(&parts);
        let longest_stubs = cache
            .shards
            .iter()
            .map(|shard| {
                let held = Instant::now();
                let lock = reading(shard);
                lock.count_below(&parent, &shown, now, window, &mut below);
                let _ = lock.generations(&shown);
                drop(lock);
                held.elapsed()
            })
            .max()
            .unwrap_or_default();
        let names = cache.len();
        // The same clear `Cache::flush` calls, with the lock timed apart from the freeing.
        let longest_flush = cache
            .shards
            .iter()
            .map(|shard| {
                let held = Instant::now();
                let mut lock = writing(shard);
                let cleared = lock.clear();
                let hold = held.elapsed();
                drop(lock);
                drop(cleared);
                hold
            })
            .max()
            .unwrap_or_default();
        // And the whole flush through `Cache::flush` itself, on the cache filled again.
        fill(&cache);
        let started = Instant::now();
        let flushed = cache.flush(&tadoru_core::cached::Flush::All).answers;
        let whole_flush = started.elapsed();
        assert_eq!(flushed, names, "the refill held what the first fill did");
        println!(
            "MEASURE names={names} shards={} browse={whole_browse:?} longest_browse_hold={longest_browse:?} longest_browse_hold_33_parts={longest_stubs:?} flush={whole_flush:?} longest_flush_hold={longest_flush:?}",
            cache.shards.len(),
        );
    }

    /// A failure's bytes are counted, it counts as a use of the name, and the
    /// sweep drops it once it is dead.
    #[test]
    fn a_failure_is_counted_used_and_swept() {
        let now = Instant::now();
        let mut entry = NameEntry::default();
        let empty = entry.heap_size();
        entry.fail(
            RecordType::A,
            Value::Failed,
            stored(Ttl::new(30).unwrap(), now + Duration::from_secs(30), 7),
        );
        assert!(
            entry.heap_size() > empty,
            "the failure's bytes escaped the bound"
        );
        assert_eq!(
            entry.last_used(),
            7,
            "a name holding a failure looked older than it is"
        );

        entry.expire(now + Duration::from_secs(31), Duration::from_secs(3_600));
        assert!(entry.failures.is_empty());
    }

    /// RFC 9520 section 3.2 bounds a cached failure between one second and five
    /// minutes. The operator's ceiling on answers is about how long a fact may
    /// be reused, and a failure is not a fact about the name.
    #[test]
    fn a_failure_is_bounded_by_its_own_rule() {
        let now = Instant::now();

        // A floor on answers must not push a failure past five minutes.
        let floored = Cache::with_shards(
            1,
            TtlLimits {
                minimum: Ttl::new(3_600).unwrap(),
                ..TtlLimits::default()
            },
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        assert!(fail(&floored, EXAMPLE, RecordType::A, 60, now));
        let hit = floored
            .get(&key(EXAMPLE), RecordType::A, now)
            .expect("a hit");
        assert_eq!(hit.ttl.seconds(), 60);

        // And a ceiling on answers must not collapse one to nothing.
        let capped = Cache::with_shards(
            1,
            TtlLimits {
                maximum: Ttl::ZERO,
                ..TtlLimits::default()
            },
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        assert!(fail(&capped, EXAMPLE, RecordType::A, 60, now));
        assert!(
            capped.get(&key(EXAMPLE), RecordType::A, now).is_some(),
            "a zero ceiling on answers deleted a failure"
        );

        // The RFC's own bounds still apply.
        let cache = cache();
        assert!(fail(&cache, EXAMPLE, RecordType::A, 86_400, now));
        let hit = cache.get(&key(EXAMPLE), RecordType::A, now).expect("a hit");
        assert_eq!(hit.ttl.seconds(), 300, "five minutes is the most allowed");
    }

    /// RFC 4343: `EXAMPLE.com` and `example.COM` are one name.
    #[test]
    fn case_does_not_make_a_second_entry() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

        assert!(
            cache
                .get(&key(b"\x07example\x03com\x00"), RecordType::A, now)
                .is_some(),
            "a lookup missed its own entry over case"
        );
    }

    /// An entry from an older configuration is stale whatever its TTL says, and the lookup missing
    /// is what makes that true.
    #[test]
    fn a_new_generation_does_not_see_the_old_entries() {
        let cache = cache();
        let now = Instant::now();
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            now,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 60, 3),
            Kept::UNCHECKED,
            stored,
        );

        let later = stored + Duration::from_secs(120);
        assert!(
            cache.get(&key(EXAMPLE), RecordType::A, later).is_none(),
            "an expired entry answered a lookup"
        );

        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 60, 1),
            Kept::UNCHECKED,
            later,
        );
        let hit = cache
            .get(&key(EXAMPLE), RecordType::A, later)
            .expect("live");
        assert_eq!(
            hit.set().map_or(0, tadoru_core::RecordSet::count),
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
        cache.insert(
            Generation::INITIAL,
            mail(EXAMPLE, 60),
            Kept::UNCHECKED,
            stored,
        );
        let bytes = cache.accounted_bytes();

        let later = stored + Duration::from_secs(120);
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            later,
        );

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
        let cache = Cache::with_shards(
            4,
            TtlLimits::default(),
            StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        let now = Instant::now();
        let mut used = std::collections::HashSet::new();

        for n in 0..64u8 {
            let label = format!("host{n}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x03com\x00");
            cache.insert(
                Generation::INITIAL,
                addresses(&wire, 300, 1),
                Kept::UNCHECKED,
                now,
            );
            used.insert(cache.shard_index(&key(&wire)));
        }

        assert_eq!(cache.len(), 64, "a name was lost between the shards");
        assert!(used.len() > 1, "64 names reached {} shard of 4", used.len());
        assert!(cache.accounted_bytes() > 0);
    }

    /// The count is one shard for each core at the least, rounded up to a power of two. More shards
    /// for each core come only where each keeps a mebibyte of answers: the default bytes take 32
    /// shards at the most, 4 MiB takes 2, and 32 KiB takes none past the count of the cores.
    #[test]
    fn the_shard_count_follows_the_cores_and_the_bytes() {
        const MIB: usize = 1024 * 1024;
        let count = |cores, per_core, bytes| Cache::shard_count(cores, per_core, bytes);
        for bytes in [Cache::DEFAULT_BYTES, 4 * MIB, 32 * 1024] {
            for (cores, shards) in [(0, 1), (1, 1), (3, 4), (16, 16), (64, 64)] {
                assert_eq!(
                    count(cores, 1, bytes),
                    shards,
                    "{cores} cores, {bytes} bytes"
                );
            }
        }
        let four = [
            (Cache::DEFAULT_BYTES, [(1, 4), (3, 16), (16, 32), (64, 64)]),
            (4 * MIB, [(1, 2), (3, 4), (16, 16), (64, 64)]),
            (32 * 1024, [(1, 1), (3, 4), (16, 16), (64, 64)]),
        ];
        for (bytes, counts) in four {
            for (cores, shards) in counts {
                assert_eq!(
                    count(cores, 4, bytes),
                    shards,
                    "{cores} cores, {bytes} bytes"
                );
            }
        }
    }

    /// The shard count is set at the start, and a reload keeps it: a new count is a new cache, and a
    /// new cache is an empty one. The reload gives each shard its share of the new bytes, or the
    /// floor of a shard where the share is below it.
    #[test]
    fn a_reload_keeps_the_shard_count() {
        const MIB: usize = 1024 * 1024;
        let cache = Cache::new(TtlLimits::default(), StaleLimits::OFF, Cache::DEFAULT_BYTES);
        let shards = cache.shards.len();
        let budgets = |cache: &Cache| -> Vec<usize> {
            cache
                .shards
                .iter()
                .map(|shard| shard.read().unwrap().budget())
                .collect()
        };
        let share = |bytes| (Cache::split(bytes).0 / shards).max(Cache::MIN_SHARD_BYTES);
        assert_eq!(budgets(&cache), vec![share(Cache::DEFAULT_BYTES); shards]);
        cache.reload(TtlLimits::default(), StaleLimits::OFF, 4 * MIB);
        assert_eq!(
            cache.shards.len(),
            shards,
            "the reload changed the shard count"
        );
        assert_eq!(budgets(&cache), vec![share(4 * MIB); shards]);
    }

    /// A count that is not a power of two would leave shards unreachable,
    /// because the index is a mask rather than a modulo.
    #[test]
    fn the_shard_count_is_rounded_up_to_a_power_of_two() {
        assert_eq!(
            Cache::with_shards(
                3,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::DEFAULT_BYTES
            )
            .shards
            .len(),
            4
        );
        assert_eq!(
            Cache::with_shards(
                0,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::DEFAULT_BYTES
            )
            .shards
            .len(),
            1
        );
        assert_eq!(
            Cache::with_shards(
                16,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::DEFAULT_BYTES
            )
            .shards
            .len(),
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
        cache.insert(
            Generation::INITIAL,
            addresses(EXAMPLE, 300, 1),
            Kept::UNCHECKED,
            stored,
        );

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
        cache.insert(
            Generation::INITIAL,
            addresses(other, 300, 1),
            Kept::UNCHECKED,
            now,
        );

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
        cache.insert(Generation::INITIAL, chaos, Kept::UNCHECKED, now);

        assert!(cache.get(&key(EXAMPLE), RecordType::CNAME, now).is_none());
        let in_chaos = CacheKey::new(name(EXAMPLE), Class::CH, Generation::INITIAL);
        assert!(cache.get(&in_chaos, RecordType::CNAME, now).is_some());
    }

    /// The store of a bare denial, its lifetime, its drop and its races.
    mod bare_denial {
        use super::*;
        use std::sync::mpsc::{Receiver, Sender, channel};
        use std::sync::{Barrier, Mutex};

        /// The longest a test waits for another thread, so a regression fails rather than hangs.
        const WAIT: Duration = Duration::from_secs(10);

        fn limits(minimum: u32, maximum: u32, bare: u32) -> TtlLimits {
            TtlLimits {
                minimum: Ttl::new(minimum).unwrap(),
                maximum: Ttl::new(maximum).unwrap(),
                denial_without_soa: Ttl::new(bare).unwrap(),
            }
        }

        fn with(limits: TtlLimits, shards: usize) -> Cache {
            Cache::with_shards(shards, limits, StaleLimits::OFF, Cache::DEFAULT_BYTES)
        }

        fn reload(cache: &Cache, limits: TtlLimits) {
            cache.reload(limits, cache.stale_limits(), Cache::DEFAULT_BYTES);
        }

        fn store(
            cache: &Cache,
            wire: &[u8],
            rtype: Option<RecordType>,
            ttl: u32,
            kept: Kept,
        ) -> bool {
            cache.insert_bare_denial(
                Generation::INITIAL,
                &bare_answer(wire, rtype, ttl),
                kept,
                Instant::now(),
            )
        }

        /// What the cache holds of a bare denial at `wire`: of the name, or of `rtype`. A denial of
        /// the name is read as an answer to TXT, which no test here stores, because
        /// [`Cache::denial`] gives no bare denial.
        fn held(
            cache: &Cache,
            wire: &[u8],
            rtype: Option<RecordType>,
            now: Instant,
        ) -> Option<Hit> {
            let hit = cache.get(&key(wire), rtype.unwrap_or(RecordType::TXT), now)?;
            let bare = match &hit.value {
                Value::NameDoesNotExist(denial) => rtype.is_none() && denial.soa.is_none(),
                Value::NoRecordsOfThisType(denial) => rtype.is_some() && denial.soa.is_none(),
                _ => false,
            };
            bare.then_some(hit)
        }

        /// `count` names whose keys live in shard `shard`, from `from` on.
        fn names_in(cache: &Cache, shard: usize, count: usize, from: usize) -> Vec<Vec<u8>> {
            (from..)
                .map(host)
                .filter(|wire| cache.shard_index(&key(wire)) == shard)
                .take(count)
                .collect()
        }

        fn shard(cache: &Cache, index: usize) -> std::sync::RwLockReadGuard<'_, Shard> {
            reading(&cache.shards[index])
        }

        /// A gate at `point`: the test hears that a thread reached it, and opens it.
        fn gate(cache: &Cache, point: Point) -> (Receiver<()>, Sender<()>) {
            let (reached, heard) = channel();
            let (open, opened) = channel::<()>();
            let opened = Mutex::new(opened);
            cache.pause.set(move |at| {
                if at == point {
                    reached.send(()).unwrap();
                    opened
                        .lock()
                        .unwrap()
                        .recv_timeout(WAIT)
                        .expect("the test opens the gate");
                }
            });
            (heard, open)
        }

        /// The limit of a bare denial is its lifetime, whatever the `ttl` field of the answer says,
        /// and `minimum_ttl` above it does not raise it. A denial with an SOA is raised.
        #[test]
        fn a_bare_denial_lives_its_limit_whatever_its_ttl() {
            let cache = with(limits(600, 86_400, 60), 1);
            let now = Instant::now();
            let mut n = 0;
            for rtype in [None, Some(RecordType::MX)] {
                for ttl in [0, 1, 2_000_000_000] {
                    n += 1;
                    let wire = host(n);
                    assert!(cache.insert_bare_denial(
                        Generation::INITIAL,
                        &bare_answer(&wire, rtype, ttl),
                        Kept::UNCHECKED,
                        now,
                    ));
                    let late = now + Duration::from_secs(59);
                    let hit = held(&cache, &wire, rtype, late).expect("live at 59 seconds");
                    assert_eq!(
                        (hit.stored.seconds(), hit.ttl.seconds()),
                        (60, 1),
                        "{rtype:?} {ttl}"
                    );
                    let ended = now + Duration::from_secs(60);
                    assert!(
                        held(&cache, &wire, rtype, ended).is_none(),
                        "{rtype:?} {ttl}"
                    );
                }
            }
            assert!(deny_name(&cache, EXAMPLE, 30, now));
            let raised = cache.denial(&key(EXAMPLE), now).unwrap();
            assert_eq!(
                raised.stored.seconds(),
                600,
                "the minimum raises a denial with an SOA"
            );
        }

        /// The lifetime is the smallest of the limit, `maximum_ttl`, the lifetime of the proof
        /// and the 30 seconds of an Indeterminate state, for both kinds.
        #[test]
        fn the_lifetime_is_the_smallest_of_its_caps() {
            let secure = Validation::Secure.kept().unwrap();
            let undecided = Validation::Indeterminate(tadoru_core::Undecided::Clock)
                .kept()
                .unwrap();
            let cases = [
                (limits(0, 30, 300), Kept::UNCHECKED, 30),
                (limits(0, 86_400, 300), Kept::UNCHECKED, 300),
                (
                    limits(0, 86_400, 300),
                    secure.with_ttl(Ttl::new(20).unwrap()),
                    20,
                ),
                (limits(0, 86_400, 300), undecided, 30),
                (limits(0, 10, 300), undecided, 10),
            ];
            for (limits, kept, expected) in cases {
                for rtype in [None, Some(RecordType::MX)] {
                    let cache = with(limits, 1);
                    assert!(
                        store(&cache, EXAMPLE, rtype, 300, kept),
                        "{limits:?} {rtype:?}"
                    );
                    let hit = held(&cache, EXAMPLE, rtype, Instant::now()).expect("stored");
                    assert_eq!(
                        hit.stored.seconds(),
                        expected,
                        "{limits:?} {kept:?} {rtype:?}"
                    );
                    assert_eq!(hit.validation, kept.validation());
                }
            }
        }

        /// A lifetime of zero stores nothing: a limit of 0, or a proof that has no time left. A
        /// limit of one second stores.
        #[test]
        fn a_bare_denial_with_no_lifetime_is_not_stored() {
            let ended = Validation::Secure.kept().unwrap().with_ttl(Ttl::ZERO);
            for rtype in [None, Some(RecordType::MX)] {
                let off = with(limits(0, 86_400, 0), 1);
                assert!(
                    !store(&off, EXAMPLE, rtype, 300, Kept::UNCHECKED),
                    "{rtype:?}"
                );
                assert_eq!(off.len(), 0, "{rtype:?}");
                let proved = with(limits(0, 86_400, 300), 1);
                assert!(!store(&proved, EXAMPLE, rtype, 300, ended), "{rtype:?}");
                assert_eq!(proved.len(), 0, "{rtype:?}");
                let short = with(limits(0, 86_400, 1), 1);
                assert!(
                    store(&short, EXAMPLE, rtype, 300, Kept::UNCHECKED),
                    "{rtype:?}"
                );
                let hit = held(&short, EXAMPLE, rtype, Instant::now()).expect("stored");
                assert_eq!(hit.stored.seconds(), 1);
            }
        }

        /// The call stores no denial with an SOA, which `Cache::deny` stores.
        #[test]
        fn a_denial_with_an_soa_is_refused() {
            let now = Instant::now();
            for rtype in [None, Some(RecordType::MX)] {
                let cache = with(limits(0, 86_400, 300), 1);
                let answer = negative(EXAMPLE, rtype, 300);
                assert!(
                    !cache.insert_bare_denial(Generation::INITIAL, &answer, Kept::UNCHECKED, now),
                    "{rtype:?}"
                );
                assert_eq!(cache.len(), 0, "{rtype:?}");
                assert!(cache.deny(Generation::INITIAL, &answer, Kept::UNCHECKED, now));
            }
        }

        /// With a stale window on, a bare denial is not served past its lifetime, not shown, and
        /// the next write at its name sweeps it. A denial with an SOA beside it is served stale.
        #[test]
        fn a_bare_denial_is_never_served_stale() {
            let on = StaleLimits::new(Ttl::new(600).unwrap(), Ttl::new(30).unwrap()).unwrap();
            let cache = Cache::with_shards(1, limits(0, 86_400, 100), on, Cache::DEFAULT_BYTES);
            let now = Instant::now();
            let (gone, nodata, kept) = (host(1), host(2), host(3));
            assert!(deny_bare(&cache, &gone, None, now));
            assert!(deny_bare(&cache, &nodata, Some(RecordType::MX), now));
            assert!(deny_name(&cache, &kept, 100, now));
            let past = now + Duration::from_secs(100);
            assert!(
                cache
                    .get_or_stale(&key(&gone), RecordType::A, past, WALL)
                    .is_none()
            );
            assert!(
                cache
                    .get_or_stale(&key(&nodata), RecordType::MX, past, WALL)
                    .is_none()
            );
            let stale = cache
                .get_or_stale(&key(&kept), RecordType::A, past, WALL)
                .expect("the denial with an SOA, stale");
            assert_eq!(stale.freshness, Freshness::Stale);

            let survey = |wire: &[u8]| cache.survey(&name(wire), Generation::INITIAL, past, None);
            assert!(survey(&gone).does_not_exist.is_none());
            assert!(survey(&nodata).entries.is_empty());
            assert!(survey(&kept).does_not_exist.is_some());

            for wire in [&gone, &nodata, &kept] {
                assert!(fail(&cache, wire, RecordType::TXT, 60, past));
            }
            let shard = shard(&cache, 0);
            assert!(shard.entry(&key(&gone)).unwrap().denial.is_none(), "swept");
            assert!(!shard.holds(&key(&nodata), RecordType::MX), "swept");
            assert!(
                shard.entry(&key(&kept)).unwrap().denial.is_some(),
                "kept for the window"
            );
        }

        /// A later answer at the name replaces a bare denial: a set of the type replaces a bare
        /// NODATA, any set replaces a bare denial of the name, and so does a denial with an SOA.
        #[test]
        fn a_later_answer_replaces_a_bare_denial() {
            let cache = with(limits(0, 86_400, 300), 1);
            let now = Instant::now();
            let (nodata, gone, denied) = (host(1), host(2), host(3));
            assert!(deny_bare(&cache, &nodata, Some(RecordType::MX), now));
            assert!(cache.insert(
                Generation::INITIAL,
                mail(&nodata, 300),
                Kept::UNCHECKED,
                now
            ));
            let hit = cache.get(&key(&nodata), RecordType::MX, now).unwrap();
            assert_eq!(hit.set(), Some(&mail(&nodata, 300)));

            assert!(deny_bare(&cache, &gone, None, now));
            assert!(held(&cache, &gone, None, now).is_some());
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(&gone, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            // `Cache::denial` gives no bare denial at all, so the read of another type says whether
            // the denial of the name is gone.
            assert!(held(&cache, &gone, None, now).is_none());
            assert!(
                cache
                    .get(&key(&gone), RecordType::A, now)
                    .unwrap()
                    .set()
                    .is_some()
            );

            assert!(deny_bare(&cache, &denied, None, now));
            assert!(deny_name(&cache, &denied, 300, now));
            let hit = cache.denial(&key(&denied), now).unwrap();
            assert!(
                matches!(&hit.value, Value::NameDoesNotExist(denial) if denial.soa == Some(soa())),
                "{hit:?}"
            );
        }

        /// A reload that lowers the limit drops each bare denial of every shard, and no other
        /// entry. Each shard holds four names: a bare denial of the name, a set beside a bare
        /// NODATA, a denial of the name with its SOA, and a NODATA with its SOA beside a failure.
        /// A reload that keeps or raises the limit drops nothing, and one that lowers
        /// `maximum_ttl` alone drops them too.
        #[test]
        fn the_drop_clears_each_bare_denial_and_no_other_entry() {
            let cache = with(limits(0, 86_400, 300), 8);
            let now = Instant::now();
            let names: Vec<Vec<Vec<u8>>> =
                (0..8).map(|at| names_in(&cache, at, 4, 1_000)).collect();
            for [gone, beside, denied, nodata] in names
                .iter()
                .map(|four| <&[_; 4]>::try_from(four.as_slice()).unwrap())
            {
                assert!(deny_bare(&cache, gone, None, now));
                assert!(cache.insert(
                    Generation::INITIAL,
                    addresses(beside, 3600, 2),
                    Kept::UNCHECKED,
                    now
                ));
                assert!(deny_bare(&cache, beside, Some(RecordType::MX), now));
                assert!(deny_name(&cache, denied, 300, now));
                assert!(deny_type(&cache, nodata, RecordType::MX, 300, now));
                assert!(fail(&cache, nodata, RecordType::TXT, 60, now));
            }
            for at in 0..8 {
                assert_eq!(shard(&cache, at).len(), 4, "shard {at}");
            }

            // A reload that raises the limit, and one that keeps it, drop nothing.
            for kept in [limits(0, 86_400, 600), limits(0, 86_400, 600)] {
                reload(&cache, kept);
                for four in &names {
                    assert!(held(&cache, &four[0], None, now).is_some());
                    assert!(held(&cache, &four[1], Some(RecordType::MX), now).is_some());
                }
            }

            reload(&cache, limits(0, 86_400, 100));
            for (at, four) in names.iter().enumerate() {
                let [gone, beside, denied, nodata] = <&[_; 4]>::try_from(four.as_slice()).unwrap();
                {
                    let shard = shard(&cache, at);
                    assert_eq!(
                        shard.len(),
                        3,
                        "shard {at}: the name of a bare denial alone goes"
                    );
                    assert!(shard.in_step(), "shard {at}");
                }
                assert!(held(&cache, gone, None, now).is_none());
                assert!(cache.get(&key(gone), RecordType::A, now).is_none());
                assert!(cache.get(&key(beside), RecordType::MX, now).is_none());
                let set = cache
                    .get(&key(beside), RecordType::A, now)
                    .expect("the set beside");
                assert_eq!(set.set(), Some(&addresses(beside, 3600, 2)));
                assert_eq!(set.stored.seconds(), 3600);
                assert!(cache.denial(&key(denied), now).is_some());
                let hit = cache
                    .get(&key(nodata), RecordType::MX, now)
                    .expect("the NODATA");
                assert!(
                    matches!(&hit.value, Value::NoRecordsOfThisType(denial) if denial.soa.is_some())
                );
                let failed = cache
                    .get(&key(nodata), RecordType::TXT, now)
                    .expect("the failure");
                assert_eq!(failed.value, Value::Failed);
            }

            // A lower `maximum_ttl` alone drops them as well.
            let gone = &names[3][0];
            assert!(deny_bare(&cache, gone, None, now));
            reload(&cache, limits(0, 3_600, 100));
            assert!(held(&cache, gone, None, now).is_none());
            assert!(shard(&cache, 3).in_step());
        }

        /// A store paused before the write lock of its shard, while a reload lowers the limit and
        /// runs its pass, reads the new limit once it holds the lock: to 0 it stores nothing, and
        /// to 100 it stores 100 and not the 300 that ran when it started.
        #[test]
        fn a_store_paused_before_its_lock_reads_the_limit_that_runs() {
            for (after, stored) in [(0, None), (100, Some(100))] {
                let cache = with(limits(0, 86_400, 300), 1);
                let (reached, open) = gate(&cache, Point::BeforeLock);
                std::thread::scope(|scope| {
                    let paused = scope.spawn(|| deny_bare(&cache, EXAMPLE, None, Instant::now()));
                    reached
                        .recv_timeout(WAIT)
                        .expect("the store reached its lock");
                    reload(&cache, limits(0, 86_400, after));
                    open.send(()).unwrap();
                    assert_eq!(paused.join().unwrap(), stored.is_some(), "to {after}");
                });
                let hit = held(&cache, EXAMPLE, None, Instant::now());
                assert_eq!(hit.map(|hit| hit.stored.seconds()), stored, "to {after}");
                assert!(shard(&cache, 0).in_step());
            }
        }

        /// A store that holds the lock and read the old limit, while the reload publishes the new
        /// one: the reload's pass waits for the lock and drops what the store wrote. At the read
        /// the store holds the write lock of its shard, so no reload can publish and finish its
        /// pass between the read and the lock.
        #[test]
        fn a_store_that_read_the_old_limit_is_dropped_by_the_pass() {
            let cache = with(limits(0, 86_400, 300), 1);
            let (read, heard_read) = channel();
            let (published, heard_published) = channel();
            let (open, opened) = channel::<()>();
            let opened = Mutex::new(opened);
            cache.pause.set(move |at| match at {
                Point::Read => {
                    read.send(()).unwrap();
                    opened
                        .lock()
                        .unwrap()
                        .recv_timeout(WAIT)
                        .expect("the test opens the gate");
                }
                Point::Published => published.send(()).unwrap(),
                Point::BeforeLock | Point::Between => {}
            });
            std::thread::scope(|scope| {
                let store = scope.spawn(|| deny_bare(&cache, EXAMPLE, None, Instant::now()));
                heard_read
                    .recv_timeout(WAIT)
                    .expect("the store read the limit under its lock");
                assert!(
                    matches!(
                        cache.shards[0].try_write(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ),
                    "the limit was read outside the lock of the shard"
                );
                let reloading = scope.spawn(|| reload(&cache, limits(0, 86_400, 0)));
                heard_published
                    .recv_timeout(WAIT)
                    .expect("the reload publishes before its pass");
                open.send(()).unwrap();
                assert!(store.join().unwrap(), "it stored by the limit it read");
                reloading.join().unwrap();
            });
            assert!(held(&cache, EXAMPLE, None, Instant::now()).is_none());
            assert_eq!(cache.len(), 0);
            assert!(shard(&cache, 0).in_step());
        }

        /// A store between the two stores of a reload reads the new limit with the old maximum.
        /// From (10, maximum 1000) to (300, maximum 100) it stores 300 seconds, more than the new
        /// maximum allows, and the pass drops it. From a limit of 0 too, so the walk that a limit
        /// of 0 on both sides skips is not skipped for a limit of 0 before alone. Then the next
        /// reload compares with the limits of this one: the same limits again drop nothing, and a
        /// lower one drops.
        #[test]
        fn a_torn_read_of_the_limits_is_dropped() {
            for start in [10, 0] {
                torn_from(start);
            }
        }

        fn torn_from(start: u32) {
            let cache = with(limits(0, 1_000, start), 1);
            let (reached, open) = gate(&cache, Point::Between);
            std::thread::scope(|scope| {
                let reloading = scope.spawn(|| reload(&cache, limits(0, 100, 300)));
                reached
                    .recv_timeout(WAIT)
                    .expect("the reload stored the limit alone");
                assert!(deny_bare(&cache, EXAMPLE, None, Instant::now()));
                let torn = held(&cache, EXAMPLE, None, Instant::now()).expect("stored");
                assert_eq!(
                    torn.stored.seconds(),
                    300,
                    "the new limit with the old maximum"
                );
                open.send(()).unwrap();
                reloading.join().unwrap();
            });
            assert!(
                held(&cache, EXAMPLE, None, Instant::now()).is_none(),
                "the pass dropped it"
            );
            cache.pause.set(|_| {});

            assert!(deny_bare(&cache, EXAMPLE, None, Instant::now()));
            let hit = held(&cache, EXAMPLE, None, Instant::now()).expect("stored");
            assert_eq!(hit.stored.seconds(), 100);
            reload(&cache, limits(0, 100, 300));
            assert!(
                held(&cache, EXAMPLE, None, Instant::now()).is_some(),
                "no limit went down"
            );
            reload(&cache, limits(0, 100, 200));
            assert!(held(&cache, EXAMPLE, None, Instant::now()).is_none());
        }

        /// Plant a bare denial through the shard, around the limit, so a test can see whether a
        /// reload walks a shard that the limit says holds none.
        fn plant(cache: &Cache, wire: &[u8], now: Instant) {
            let key = key(wire);
            let hash = cache.counted(&key);
            let moment = shard::Moment {
                now,
                window: Duration::ZERO,
                tick: cache.tick(now),
            };
            let ttl = Ttl::new(300).unwrap();
            let denied = shard::Denied {
                key,
                hash,
                rtype: None,
                denial: Denial::bare(),
                ttl,
                expires_at: now + Duration::from_secs(300),
                validation: Validation::Unchecked,
            };
            assert!(writing(&cache.shards[0]).deny(denied, moment));
        }

        /// With a limit of 0 before and after, a reload that lowers `maximum_ttl` walks no shard:
        /// the planted bare denial stays. With a limit above 0 before, the same reload walks and
        /// drops it.
        #[test]
        fn a_reload_with_no_limit_on_either_side_walks_nothing() {
            for (before, walked) in [(0, false), (10, true)] {
                let cache = with(limits(0, 1_000, before), 1);
                let now = Instant::now();
                plant(&cache, EXAMPLE, now);
                reload(&cache, limits(0, 100, 0));
                assert_eq!(
                    held(&cache, EXAMPLE, None, now).is_none(),
                    walked,
                    "from a limit of {before}"
                );
            }
        }

        /// `Cache::limits` gives back the three limits the cache was built with, and those of a
        /// reload after it.
        #[test]
        fn the_limits_read_back_as_they_were_set() {
            let first = limits(30, 86_400, 300);
            let cache = with(first, 2);
            assert_eq!(cache.limits(), first);
            let second = limits(0, 600, 60);
            reload(&cache, second);
            assert_eq!(cache.limits(), second);
        }

        /// A stress test with no gate on its own: four threads store bare denials across eight
        /// shards while the limit goes from 300 to 0. Once the reload returns and the threads end,
        /// no bare denial is left, whatever the schedule was.
        #[test]
        fn no_bare_denial_outlives_a_reload_to_zero() {
            let cache = with(limits(0, 86_400, 300), 8);
            let start = Barrier::new(5);
            std::thread::scope(|scope| {
                for thread in 0..4 {
                    let (cache, start) = (&cache, &start);
                    scope.spawn(move || {
                        start.wait();
                        for n in 0..500 {
                            deny_bare(cache, &host(thread * 1_000 + n), None, Instant::now());
                        }
                    });
                }
                start.wait();
                reload(&cache, limits(0, 86_400, 0));
            });
            assert_eq!(cache.len(), 0);
            for at in 0..8 {
                assert!(shard(&cache, at).in_step(), "shard {at}");
            }
        }
    }

    mod flush_and_survey {
        use super::*;
        use tadoru_core::cached::{Flush, Kind, Label};

        fn wire(text: &str) -> Vec<u8> {
            Name::from_text(text).unwrap().wire().to_vec()
        }

        fn at(text: &str) -> Name<'static> {
            Name::from_text(text).unwrap()
        }

        fn spread() -> Cache {
            Cache::with_shards(
                8,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::DEFAULT_BYTES,
            )
        }

        fn store(cache: &Cache, text: &str, now: Instant) {
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(&wire(text), 300, 1),
                Kept::UNCHECKED,
                now
            ));
        }

        fn holds(cache: &Cache, text: &str, now: Instant) -> bool {
            cache.get(&key(&wire(text)), RecordType::A, now).is_some()
        }

        /// A browse shows the time to live that is left, the number a client gets now.
        #[test]
        fn an_answer_shows_its_remaining_ttl() {
            let cache = cache();
            let now = Instant::now();
            store(&cache, "example.com", now);
            let later = now + Duration::from_secs(100);
            let used = || {
                reading(&cache.shards[0])
                    .entry(&key(EXAMPLE))
                    .map(NameEntry::last_used)
            };
            let before = used();
            let answers = cache.survey(&at("example.com"), Generation::INITIAL, later, None);
            assert_eq!(used(), before, "a browse made the name look used");
            let [entry] = answers.entries.as_slice() else {
                panic!("{answers:?}");
            };
            assert_eq!(entry.ttl.seconds(), 200);
            assert!(!entry.stale);
            let Kind::Records(records) = &entry.kind else {
                panic!("{entry:?}");
            };
            assert_eq!(records[0].to_string(), "example.com. 200 IN A 192.0.2.1");
        }

        /// Each kind is shown at its own name: records, a NODATA with its SOA, a failure, and a
        /// denial of the whole name.
        #[test]
        fn each_kind_is_shown() {
            let cache = cache();
            let now = Instant::now();
            store(&cache, "example.com", now);
            assert!(deny_type(&cache, EXAMPLE, RecordType::MX, 300, now));
            assert!(cache.fail(
                Generation::INITIAL,
                name(EXAMPLE),
                Class::IN,
                RecordType::AAAA,
                Ttl::new(60).unwrap(),
                now
            ));
            assert!(deny_name(&cache, &wire("gone.example.com"), 300, now));

            let answers = cache.survey(&at("example.com"), Generation::INITIAL, now, None);
            let kinds: Vec<(RecordType, &Kind)> = answers
                .entries
                .iter()
                .map(|entry| (entry.rtype, &entry.kind))
                .collect();
            assert!(
                matches!(kinds[0], (RecordType::A, Kind::Records(_))),
                "{kinds:?}"
            );
            assert!(
                matches!(kinds[1], (RecordType::MX, Kind::NoRecords { .. })),
                "{kinds:?}"
            );
            assert!(
                matches!(kinds[2], (RecordType::AAAA, Kind::Failed)),
                "{kinds:?}"
            );
            assert!(answers.does_not_exist.is_none());

            let gone = cache.survey(&at("gone.example.com"), Generation::INITIAL, now, None);
            assert!(gone.entries.is_empty());
            let denied = gone.does_not_exist.expect("the denial of the name");
            assert_eq!(denied.ttl.seconds(), 300);
            assert_eq!(denied.soa.expect("its SOA").ttl.seconds(), 300);
        }

        /// A denial with no SOA shows as its kind with no SOA, with the time and the state of any
        /// denial. One with its SOA shows the SOA with the time that is left. Past its lifetime,
        /// inside the stale window, a bare denial shows nowhere, where one with its SOA shows stale.
        #[test]
        fn the_browse_shows_a_denial_with_no_soa() {
            let on = StaleLimits::new(Ttl::new(600).unwrap(), Ttl::new(30).unwrap()).unwrap();
            let cache = Cache::with_shards(8, bare_limits(200), on, Cache::DEFAULT_BYTES);
            let now = Instant::now();
            assert!(deny_type(
                &cache,
                &wire("soa.example.com"),
                RecordType::MX,
                300,
                now
            ));
            assert!(deny_name(&cache, &wire("gone.example.com"), 300, now));
            assert!(deny_bare(
                &cache,
                &wire("bare.example.com"),
                Some(RecordType::MX),
                now
            ));
            assert!(deny_bare(&cache, &wire("lost.example.com"), None, now));
            let later = now + Duration::from_secs(50);
            let survey = |text: &str| cache.survey(&at(text), Generation::INITIAL, later, None);

            let with_soa = survey("soa.example.com");
            let [entry] = with_soa.entries.as_slice() else {
                panic!("{with_soa:?}");
            };
            let Kind::NoRecords { soa: Some(record) } = &entry.kind else {
                panic!("{entry:?}");
            };
            assert_eq!((entry.ttl.seconds(), record.ttl.seconds()), (250, 250));
            assert_eq!(record.rdata, soa().rdata);
            let gone = survey("gone.example.com")
                .does_not_exist
                .expect("the denial of the name");
            assert_eq!(gone.soa.map(|record| record.ttl.seconds()), Some(250));

            let bare = survey("bare.example.com");
            let [entry] = bare.entries.as_slice() else {
                panic!("{bare:?}");
            };
            assert_eq!(entry.rtype, RecordType::MX);
            assert_eq!(entry.kind, Kind::NoRecords { soa: None });
            assert_eq!(entry.ttl.seconds(), 150);
            assert!(!entry.stale);
            assert_eq!(entry.validation, Validation::Unchecked);
            assert!(bare.does_not_exist.is_none());

            let lost = survey("lost.example.com");
            assert!(lost.entries.is_empty(), "{lost:?}");
            let denied = lost.does_not_exist.expect("the bare denial of the name");
            assert_eq!(denied.soa, None);
            assert_eq!(denied.ttl.seconds(), 150);
            assert!(!denied.stale);
            assert_eq!(denied.validation, Validation::Unchecked);

            // At 350 seconds every denial is past its lifetime and inside the window of 600.
            let past = now + Duration::from_secs(350);
            let survey = |text: &str| cache.survey(&at(text), Generation::INITIAL, past, None);
            let with_soa = survey("soa.example.com");
            let [entry] = with_soa.entries.as_slice() else {
                panic!("{with_soa:?}");
            };
            assert!(entry.stale, "{entry:?}");
            let gone = survey("gone.example.com");
            assert!(
                gone.does_not_exist
                    .as_ref()
                    .is_some_and(|denied| denied.stale),
                "{gone:?}"
            );
            let bare = survey("bare.example.com");
            assert!(bare.entries.is_empty(), "{bare:?}");
            let lost = survey("lost.example.com");
            assert!(lost.does_not_exist.is_none(), "{lost:?}");
        }

        /// A denial above answers the name, so the browse names it.
        #[test]
        fn a_denial_above_is_named() {
            let cache = spread();
            let now = Instant::now();
            assert!(deny_name(&cache, EXAMPLE, 300, now));
            let answers = cache.survey(&at("www.example.com"), Generation::INITIAL, now, None);
            assert_eq!(answers.denied_by, Some(at("example.com")));
        }

        /// The labels below are counted per label and in canonical order, and only where asked.
        #[test]
        fn labels_below_are_counted_and_ordered() {
            let cache = spread();
            let now = Instant::now();
            for text in [
                "x.example",
                "c.x.example",
                "b.x.example",
                "a.example",
                "example",
            ] {
                store(&cache, text, now);
            }
            let mut counted = tadoru_core::cached::BelowNames::new();
            let answers =
                cache.survey(&at("example"), Generation::INITIAL, now, Some(&mut counted));
            let label = |text: &[u8]| Label::new(text).unwrap();
            assert_eq!(counted.names_under(&label(b"a")), 1);
            assert_eq!(counted.names_under(&label(b"x")), 3);
            assert_eq!(answers.totals.names, 5);
            assert_eq!(
                counted.names_under(&label(b"A")),
                1,
                "a label keeps no case"
            );
        }

        /// An older generation is hidden from the browse and counted apart.
        #[test]
        fn an_older_generation_is_hidden_and_counted() {
            let cache = cache();
            let now = Instant::now();
            store(&cache, "example.com", now);
            let answers = cache.survey(&at("example.com"), Generation::new(1), now, None);
            assert!(answers.entries.is_empty());
            assert_eq!((answers.totals.names, answers.totals.older), (0, 1));
        }

        /// A value kept for serve-stale is shown as stale, with nothing left of its time to live.
        #[test]
        fn a_stale_value_is_shown_as_stale() {
            let cache = Cache::with_shards(
                1,
                TtlLimits::default(),
                StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
                Cache::DEFAULT_BYTES,
            );
            let now = Instant::now();
            store(&cache, "example.com", now);
            let later = now + Duration::from_secs(400);
            let answers = cache.survey(&at("example.com"), Generation::INITIAL, later, None);
            let [entry] = answers.entries.as_slice() else {
                panic!("{answers:?}");
            };
            assert!(entry.stale);
            assert_eq!(
                entry.ttl.seconds(),
                30,
                "the stale answer time to live a client gets"
            );
        }

        /// A name alone goes, and its neighbors above, beside and below stay.
        #[test]
        fn a_name_alone_goes_and_its_neighbors_stay() {
            let cache = spread();
            let now = Instant::now();
            for text in [
                "example.com",
                "www.example.com",
                "mail.example.com",
                "a.www.example.com",
            ] {
                store(&cache, text, now);
            }
            assert_eq!(cache.flush(&Flush::Name(at("www.example.com"))).answers, 1);
            assert!(!holds(&cache, "www.example.com", now));
            for text in ["example.com", "mail.example.com", "a.www.example.com"] {
                assert!(holds(&cache, text, now), "{text}");
            }
        }

        /// `Below` takes the name and its tree, and a name beside the tree stays.
        #[test]
        fn below_takes_the_tree() {
            let cache = spread();
            let now = Instant::now();
            for text in [
                "example.com",
                "www.example.com",
                "a.b.example.com",
                "example.net",
            ] {
                store(&cache, text, now);
            }
            assert_eq!(cache.flush(&Flush::Below(at("example.com"))).answers, 3);
            assert!(holds(&cache, "example.net", now));
            assert_eq!(cache.len(), 1);
        }

        /// A denial of a name above, and a DNAME above, go with a flush of the name below, and
        /// what else the name above holds stays.
        #[test]
        fn a_denial_and_a_dname_above_go_too() {
            let cache = spread();
            let now = Instant::now();
            assert!(deny_name(&cache, EXAMPLE, 300, now));
            assert_eq!(cache.flush(&Flush::Name(at("www.example.com"))).answers, 1);
            assert!(cache.denial(&key(EXAMPLE), now).is_none());
            assert!(cache.is_empty(), "a name left with nothing goes whole");

            let dname = RecordSet::new(vec![Record::new(
                at("example.org"),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Dname(at("example.net")),
            )])
            .unwrap();
            assert!(cache.insert(Generation::INITIAL, dname, Kept::UNCHECKED, now));
            assert!(cache.insert(
                Generation::INITIAL,
                mail(&wire("example.org"), 300),
                Kept::UNCHECKED,
                now
            ));
            assert_eq!(cache.flush(&Flush::Below(at("www.example.org"))).answers, 1);
            let org = key(&wire("example.org"));
            assert!(cache.get(&org, RecordType::DNAME, now).is_none());
            assert!(cache.get(&org, RecordType::MX, now).is_some());
        }

        /// A flush takes a name in every generation.
        #[test]
        fn every_generation_goes() {
            let cache = spread();
            let now = Instant::now();
            store(&cache, "example.com", now);
            let set = addresses(&wire("example.com"), 300, 1);
            assert!(cache.insert(Generation::new(1), set, Kept::UNCHECKED, now));
            assert_eq!(cache.flush(&Flush::Name(at("EXAMPLE.com"))).answers, 2);
            assert!(cache.is_empty());
        }

        fn in_step(cache: &Cache) -> bool {
            cache.shards.iter().all(|shard| reading(shard).in_step())
        }

        /// Each partial flush keeps the byte count and the sample list in step with what is held:
        /// a name, a tree, and the denial and DNAME taken off a name above that holds more.
        #[test]
        fn a_partial_flush_keeps_the_accounting_in_step() {
            let cache = spread();
            let now = Instant::now();
            for n in 0..200u32 {
                store(&cache, &format!("n{n}.a.example"), now);
                store(&cache, &format!("n{n}.b.example"), now);
            }
            assert!(deny_name(&cache, &wire("c.example"), 300, now));
            assert!(cache.insert(
                Generation::INITIAL,
                mail(&wire("d.example"), 300),
                Kept::UNCHECKED,
                now
            ));
            assert!(deny_type(
                &cache,
                &wire("d.example"),
                RecordType::A,
                300,
                now
            ));
            assert!(in_step(&cache));
            assert_eq!(cache.flush(&Flush::Name(at("n7.a.example"))).answers, 1);
            assert!(in_step(&cache));
            assert_eq!(cache.flush(&Flush::Below(at("b.example"))).answers, 200);
            assert!(in_step(&cache));
            assert_eq!(cache.flush(&Flush::Name(at("x.c.example"))).answers, 1);
            assert!(in_step(&cache));
            assert_eq!(
                cache.len(),
                199 + 1,
                "the denied name went whole, the mail name stayed"
            );
            for n in 0..100u32 {
                store(&cache, &format!("again{n}.example"), now);
            }
            assert!(in_step(&cache));
        }

        /// After a flush of everything the cache holds nothing and accounts for what an empty one
        /// does, and it fills to its budget again, which a sample list out of step would stop.
        #[test]
        fn the_accounting_stays_right() {
            let empty = Cache::with_shards(4, TtlLimits::default(), StaleLimits::OFF, 128 * 1024);
            let baseline = empty.accounted_bytes();
            let cache = Cache::with_shards(4, TtlLimits::default(), StaleLimits::OFF, 128 * 1024);
            let now = Instant::now();
            let fill = |cache: &Cache| {
                for n in 0..2_000u32 {
                    let text = format!("n{n}.example");
                    let key = key(&wire(&text));
                    cache.record(&key);
                    cache.insert(
                        Generation::INITIAL,
                        addresses(&wire(&text), 300, 1),
                        Kept::UNCHECKED,
                        now,
                    );
                }
            };
            fill(&cache);
            let full = cache.len();
            assert!(full > 0);
            assert_eq!(cache.flush(&Flush::All).answers, full);
            assert_eq!(cache.len(), 0);
            assert_eq!(cache.accounted_bytes(), baseline);
            fill(&cache);
            assert!(
                cache.len() >= full / 2,
                "{} of {full} came back",
                cache.len()
            );
            assert!(cache.accounted_bytes() <= 128 * 1024);
        }
    }

    /// The route of a stub.
    mod stub_route {
        use super::*;

        fn apex() -> Name<'static> {
            name(b"\x07example\x03com\x00")
        }

        fn in_stub(wire: &[u8]) -> CacheKey<'static> {
            CacheKey::in_stub(name(wire), Class::IN, Generation::INITIAL, apex())
        }

        fn stub() -> Partition<'static> {
            Partition::in_stub(Generation::INITIAL, apex())
        }

        /// A public set and a set of a stub at one name are two entries, and a key of one route
        /// reads the entry of that route alone.
        #[test]
        fn a_stub_entry_and_a_public_one_do_not_meet() {
            let cache = stale_cache();
            let now = Instant::now();
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.insert(stub(), addresses(EXAMPLE, 300, 2), Kept::UNCHECKED, now));
            let public = cache
                .get(&key(EXAMPLE), RecordType::A, now)
                .expect("the public set");
            let private = cache
                .get(&in_stub(EXAMPLE), RecordType::A, now)
                .expect("the stub set");
            assert_eq!(public.set().map(RecordSet::count), Some(1));
            assert_eq!(private.set().map(RecordSet::count), Some(2));
            assert_eq!(cache.len(), 2);
            // A failure of the stub does not answer the public route.
            let failed = host(7);
            assert!(cache.fail(
                stub(),
                name(&failed),
                Class::IN,
                RecordType::A,
                Ttl::new(30).unwrap(),
                now
            ));
            assert!(cache.get(&key(&failed), RecordType::A, now).is_none());
            assert!(cache.get(&in_stub(&failed), RecordType::A, now).is_some());
        }

        /// A snapshot leaves the entries of a stub out: its form has no place for the route.
        #[test]
        fn a_snapshot_leaves_the_entries_of_a_stub_out() {
            let cache = stale_cache();
            let now = Instant::now();
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.insert(stub(), addresses(EXAMPLE, 300, 2), Kept::UNCHECKED, now));
            let only = host(8);
            assert!(cache.insert(stub(), addresses(&only, 300, 2), Kept::UNCHECKED, now));
            let bytes = cache.write_snapshot(
                Generation::INITIAL,
                &[],
                b"identity".to_vec(),
                Vec::new(),
                None,
            );
            let read = snapshot::decode(&bytes).expect("a file this build wrote");
            let names: Vec<&Name<'static>> = read.blocks.iter().map(|block| &block.name).collect();
            assert_eq!(names, [&name(EXAMPLE)]);
            let sizes: Vec<usize> = read
                .blocks
                .iter()
                .flat_map(|block| block.values.iter())
                .filter_map(|saved| match &saved.held {
                    snapshot::Held::Records(set) => Some(set.count()),
                    _ => None,
                })
                .collect();
            assert_eq!(sizes, [1], "the public set alone");
        }

        /// A flush of a name, or of the names below one, reaches the entries of every route.
        #[test]
        fn a_flush_of_a_name_reaches_every_route() {
            for below in [false, true] {
                let cache = stale_cache();
                let now = Instant::now();
                assert!(cache.insert(
                    Generation::INITIAL,
                    addresses(EXAMPLE, 300, 1),
                    Kept::UNCHECKED,
                    now
                ));
                assert!(cache.insert(stub(), addresses(EXAMPLE, 300, 2), Kept::UNCHECKED, now));
                let flush = match below {
                    true => tadoru_core::cached::Flush::Below(name(EXAMPLE)),
                    false => tadoru_core::cached::Flush::Name(name(EXAMPLE)),
                };
                cache.flush(&flush);
                assert!(
                    cache.get(&key(EXAMPLE), RecordType::A, now).is_none(),
                    "{below}"
                );
                assert!(
                    cache.get(&in_stub(EXAMPLE), RecordType::A, now).is_none(),
                    "{below}"
                );
            }
        }

        /// A browse of the shared part alone, with no part of a stub shown, lists no name of a stub
        /// below a name and counts it as older, as a name that no query of these parts reads.
        #[test]
        fn a_browse_of_the_shared_part_alone_leaves_the_stub_out() {
            let cache = stale_cache();
            let now = Instant::now();
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            let only = host(9);
            assert!(cache.insert(stub(), addresses(&only, 300, 2), Kept::UNCHECKED, now));
            let mut counted = tadoru_core::cached::BelowNames::new();
            let answers = cache.survey(&apex(), Generation::INITIAL, now, Some(&mut counted));
            assert_eq!(answers.totals.names, 1);
            assert_eq!(answers.totals.older, 1);
            // The bytes are those of the whole cache, which the memory bound holds.
            assert_eq!(answers.totals.bytes, cache.accounted_bytes());
            let label = name(&only);
            let label = label.labels().next().expect("a label");
            let label = tadoru_core::cached::Label::new(label).expect("a label");
            assert_eq!(counted.names_under(&label), 0, "a name of a stub listed");
        }

        /// A browse that reads the part of a stub shows the entries at a name of the stub, counts
        /// the names of the stub below a name, and counts them in the totals. A name of an older
        /// trust epoch of the stub counts as older, as an older generation does, and the shared
        /// entry at the same name is not shown in the part of the stub.
        #[test]
        fn a_browse_reads_the_part_of_a_stub() {
            let cache = stale_cache();
            let now = Instant::now();
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            let only = host(9);
            let current = stub().at_epoch(2);
            assert!(cache.insert(
                current.clone(),
                addresses(&only, 300, 2),
                Kept::UNCHECKED,
                now
            ));
            let old = host(10);
            assert!(cache.insert(
                stub().at_epoch(1),
                addresses(&old, 300, 3),
                Kept::UNCHECKED,
                now
            ));
            let shown = Shown::new(&[Partition::from(Generation::INITIAL), current.clone()]);
            let mut counted = tadoru_core::cached::BelowNames::new();
            let answers = cache.survey_within(&apex(), &current, &shown, now, Some(&mut counted));
            assert!(
                answers.entries.is_empty(),
                "the shared entry at the apex is shown"
            );
            assert_eq!(answers.totals.names, 2);
            assert_eq!(answers.totals.older, 1);
            let label = |wire: &[u8]| {
                let owner = name(wire);
                let first = owner.labels().next().expect("a label");
                tadoru_core::cached::Label::new(first).expect("a label")
            };
            assert_eq!(
                counted.names_under(&label(&only)),
                1,
                "the name of the stub"
            );
            assert_eq!(counted.names_under(&label(&old)), 0, "an older epoch");
            let at = cache.survey_within(&name(&only), &current, &shown, now, None);
            assert_eq!(at.entries.len(), 1, "{:?}", at.entries);
            let shared = cache.survey_within(
                &name(&only),
                &Partition::from(Generation::INITIAL),
                &shown,
                now,
                None,
            );
            assert!(shared.entries.is_empty(), "the shared part shows the stub");
        }

        /// A denial above a name of a stub is read in the part of the stub, up to its apex and no
        /// higher: a denial at the apex answers the names below it, and one above the apex, in the
        /// same part, belongs to no name of the route.
        #[test]
        fn a_denial_above_a_name_of_a_stub_stops_at_its_apex() {
            let cache = stale_cache();
            let now = Instant::now();
            let below = name(&host(9));
            let deny = |wire: &[u8]| {
                assert!(cache.deny(stub(), &negative(wire, None, 300), Kept::UNCHECKED, now));
            };
            deny(b"\x03com\x00");
            let shown = Shown::new(&[Partition::from(Generation::INITIAL), stub()]);
            let answers = cache.survey_within(&below, &stub(), &shown, now, None);
            assert_eq!(answers.denied_by, None, "a denial above the apex");
            deny(EXAMPLE);
            let answers = cache.survey_within(&below, &stub(), &shown, now, None);
            assert_eq!(answers.denied_by, Some(apex()));
            let shared = cache.survey_within(
                &below,
                &Partition::from(Generation::INITIAL),
                &shown,
                now,
                None,
            );
            assert_eq!(shared.denied_by, None, "the shared part reads the stub");
        }

        /// A name that the shared part and the part of a stub both hold, of two types, counts once
        /// in the names of the totals. Review found it counted for each key.
        #[test]
        fn a_name_in_two_parts_counts_once() {
            let cache = stale_cache();
            let now = Instant::now();
            assert!(cache.insert(
                Generation::INITIAL,
                addresses(EXAMPLE, 300, 1),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.insert(stub(), addresses(EXAMPLE, 300, 2), Kept::UNCHECKED, now));
            assert!(cache.insert(
                stub().at_epoch(1),
                addresses(EXAMPLE, 300, 3),
                Kept::UNCHECKED,
                now
            ));
            let shown = Shown::new(&[Partition::from(Generation::INITIAL), stub()]);
            let answers = cache.survey_within(&apex(), &stub(), &shown, now, None);
            assert_eq!(answers.totals.names, 1, "{:?}", answers.totals);
            assert_eq!(answers.totals.older, 1, "{:?}", answers.totals);
        }

        /// A key of a stub counts its apex in the bytes it owns.
        #[test]
        fn a_key_of_a_stub_counts_its_apex() {
            assert_eq!(
                in_stub(EXAMPLE).heap_size(),
                key(EXAMPLE).heap_size() + apex().wire_len()
            );
        }
    }

    /// The part of a `[[forward]]`, at its trust epoch.
    mod forward_route {
        use super::*;

        fn suffix() -> Name<'static> {
            name(EXAMPLE)
        }

        fn forward() -> Partition<'static> {
            Partition::in_forward(Generation::INITIAL, suffix())
        }

        fn shared() -> Partition<'static> {
            Partition::from(Generation::INITIAL)
        }

        fn label(wire: &[u8]) -> tadoru_core::cached::Label {
            let owner = name(wire);
            let first = owner.labels().next().expect("a label");
            tadoru_core::cached::Label::new(first).expect("a label")
        }

        /// A lookup reads through a key that borrows its name from the query and its route from the
        /// part that the route names for one query. Each reader finds through it what a write filed
        /// under an owned key, in another case and in a cache of many shards, so the two keys hash
        /// to one shard and to one slot. The borrowed key of another part or epoch finds nothing.
        #[test]
        fn a_borrowed_key_finds_the_entry_of_an_owned_key() {
            let cache = Cache::with_shards(
                16,
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::DEFAULT_BYTES,
            );
            let now = Instant::now();
            let part = forward().at_epoch(2);
            let gone = b"\x07missing\x07example\x03com\x00";
            assert!(cache.insert(
                part.clone(),
                addresses(EXAMPLE, 300, 2),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.deny(
                part.clone(),
                &negative(gone, None, 300),
                Kept::UNCHECKED,
                now
            ));
            let owned = CacheKey::within(name(EXAMPLE), Class::IN, &part);

            // The names as a query holds them, borrowed from its bytes, in a case of their own.
            let asked = Name::parse(b"\x07ExAmPlE\x03CoM\x00", 0).unwrap().0;
            let missing = Name::parse(b"\x07MiSsInG\x07example\x03COM\x00", 0)
                .unwrap()
                .0;
            let route = part.borrowed();
            let key = CacheKey::borrowing(&asked, Class::IN, &route);

            let hit = cache
                .get(&key, RecordType::A, now)
                .expect("the set of the forward");
            assert_eq!(hit.set().map(RecordSet::count), Some(2));
            assert!(cache.get_or_stale(&key, RecordType::A, now, 0).is_some());
            let peeked = cache.peek(&key, RecordType::A, now).expect("the entry");
            assert!(!peeked.asked);
            assert!(cache.claim(&key, RecordType::A, peeked.expires_at, now));
            cache.mark_asked(&key, &[RecordType::A], now);
            assert!(
                cache
                    .peek(&owned, RecordType::A, now)
                    .expect("the entry")
                    .asked
            );
            let before = cache.times_asked(&owned);
            cache.record(&key);
            assert!(
                cache.times_asked(&owned) > before,
                "the count of the owned key"
            );
            let denial = cache
                .denial(&CacheKey::borrowing(&missing, Class::IN, &route), now)
                .expect("the denial of the forward");
            assert!(matches!(denial.value, Value::NameDoesNotExist(_)));

            for other in [shared(), forward(), forward().at_epoch(1)] {
                let elsewhere = CacheKey::borrowing(&asked, Class::IN, &other);
                assert!(
                    cache.get(&elsewhere, RecordType::A, now).is_none(),
                    "{other:?}"
                );
            }
        }

        /// A set of the shared part, a set of a forward and a set of the same forward at a later
        /// epoch are three entries at one name. A key of one reads that one alone, and the key of
        /// the forward at its new epoch reads nothing of the old one.
        #[test]
        fn a_forward_entry_is_of_its_part_and_its_epoch() {
            let cache = stale_cache();
            let now = Instant::now();
            for (part, count) in [(shared(), 1), (forward(), 2), (forward().at_epoch(1), 3)] {
                assert!(cache.insert(part, addresses(EXAMPLE, 300, count), Kept::UNCHECKED, now));
            }
            assert_eq!(cache.len(), 3);
            for (part, count) in [(shared(), 1), (forward(), 2), (forward().at_epoch(1), 3)] {
                let key = CacheKey::within(name(EXAMPLE), Class::IN, &part);
                let found = cache
                    .get(&key, RecordType::A, now)
                    .expect("the set of its part");
                assert_eq!(found.set().map(RecordSet::count), Some(count), "{part:?}");
            }
            let unread = CacheKey::within(name(EXAMPLE), Class::IN, &forward().at_epoch(2));
            assert!(cache.get(&unread, RecordType::A, now).is_none());
        }

        /// A browse reads the part of a forward at its epoch: its names below, its entries, and its
        /// names in the totals. A name of an older epoch of the forward counts as older, and the
        /// shared part shows nothing of the forward.
        #[test]
        fn a_browse_reads_the_part_of_a_forward() {
            let cache = stale_cache();
            let now = Instant::now();
            let only = host(9);
            let old = host(10);
            let current = forward().at_epoch(2);
            assert!(cache.insert(
                current.clone(),
                addresses(&only, 300, 2),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.insert(
                forward().at_epoch(1),
                addresses(&old, 300, 3),
                Kept::UNCHECKED,
                now
            ));
            let shown = Shown::new(&[shared(), current.clone()]);
            let mut counted = tadoru_core::cached::BelowNames::new();
            let answers = cache.survey_within(&suffix(), &current, &shown, now, Some(&mut counted));
            assert_eq!(answers.totals.names, 1);
            assert_eq!(answers.totals.older, 1);
            assert_eq!(
                counted.names_under(&label(&only)),
                1,
                "the name of the forward"
            );
            assert_eq!(counted.names_under(&label(&old)), 0, "an older epoch");
            let at = cache.survey_within(&name(&only), &current, &shown, now, None);
            assert_eq!(at.entries.len(), 1, "{:?}", at.entries);
            assert!(at.entries.iter().all(|entry| entry.stub.is_none()));
            let in_shared = cache.survey_within(&name(&only), &shared(), &shown, now, None);
            assert!(
                in_shared.entries.is_empty(),
                "the shared part shows the forward"
            );
            // A browse of the shared part alone counts the name of the forward as older.
            let alone = cache.survey(&suffix(), Generation::INITIAL, now, None);
            assert_eq!(alone.totals.names, 0);
            assert_eq!(alone.totals.older, 2);
        }

        /// A denial above a name of a forward is read in the part of the forward up to its suffix,
        /// and no higher: the names above the suffix go to another route.
        #[test]
        fn a_denial_above_a_name_of_a_forward_stops_at_its_suffix() {
            let cache = stale_cache();
            let now = Instant::now();
            let below = name(&host(9));
            let deny = |wire: &[u8]| {
                assert!(cache.deny(forward(), &negative(wire, None, 300), Kept::UNCHECKED, now));
            };
            deny(b"\x03com\x00");
            let shown = Shown::new(&[shared(), forward()]);
            let answers = cache.survey_within(&below, &forward(), &shown, now, None);
            assert_eq!(answers.denied_by, None, "a denial above the suffix");
            deny(EXAMPLE);
            let answers = cache.survey_within(&below, &forward(), &shown, now, None);
            assert_eq!(answers.denied_by, Some(suffix()));
        }

        /// The spans of a forward are of its part at its epoch alone: epoch 0 for a forward that
        /// does not validate, and its trust epoch for one that does. Where the parts shown leave
        /// the forward out, its spans are of no part, at epoch 0 as at epoch 1. The first version
        /// read the spans of a forward left out with the shared part at epoch 0. Found by review.
        #[test]
        fn the_spans_of_a_forward_follow_its_part() {
            let generation = Generation::INITIAL;
            let via = |epoch| tadoru_core::Via::Forward(suffix(), epoch);
            let at_three = Shown::new(&[shared(), forward().at_epoch(3)]);
            assert!(at_three.holds_spans(&via(3), generation));
            assert!(!at_three.holds_spans(&via(2), generation));
            assert!(!at_three.holds_spans(&via(0), generation));
            let at_zero = Shown::new(&[shared(), forward()]);
            assert!(at_zero.holds_spans(&via(0), generation));
            assert!(!at_zero.holds_spans(&via(1), generation));
            assert!(!at_zero.holds_spans(&via(0), Generation::new(1)));
            let without = Shown::new(&[shared()]);
            assert!(!without.holds_spans(&via(0), generation));
            assert!(!without.holds_spans(&via(1), generation));
            assert!(without.holds_spans(&tadoru_core::Via::Upstream, generation));
        }

        /// A flush of a name reaches the part of a forward, at every epoch.
        #[test]
        fn a_flush_of_a_name_reaches_the_part_of_a_forward() {
            let cache = stale_cache();
            let now = Instant::now();
            for part in [shared(), forward(), forward().at_epoch(1)] {
                assert!(cache.insert(part, addresses(EXAMPLE, 300, 1), Kept::UNCHECKED, now));
            }
            let flushed = cache.flush(&tadoru_core::cached::Flush::Name(name(EXAMPLE)));
            assert_eq!(flushed.answers, 3);
            assert_eq!(cache.len(), 0);
        }

        /// A snapshot holds the part of each forward it is given at its trust epoch,
        /// beside the shared part, and no older epoch of it. A load files each name of a forward
        /// in the part of the same forward at the epoch that runs then, and a name of a suffix
        /// where no forward runs is not filed.
        #[test]
        fn a_snapshot_keeps_the_part_of_a_forward_at_its_epoch() {
            let cache = snapshot_cache();
            let now = Instant::now();
            let current = forward().at_epoch(2);
            let (only, old) = (host(9), host(10));
            assert!(cache.insert(shared(), addresses(EXAMPLE, 300, 1), Kept::UNCHECKED, now));
            assert!(cache.insert(
                current.clone(),
                addresses(&only, 300, 2),
                Kept::UNCHECKED,
                now
            ));
            assert!(cache.insert(
                forward().at_epoch(1),
                addresses(&old, 300, 3),
                Kept::UNCHECKED,
                now
            ));
            let stub = Partition::in_stub(Generation::INITIAL, suffix());
            assert!(cache.insert(stub, addresses(&host(11), 300, 1), Kept::UNCHECKED, now));
            let bytes = cache.write_snapshot(
                Generation::INITIAL,
                std::slice::from_ref(&current),
                b"identity".to_vec(),
                Vec::new(),
                None,
            );
            let read = snapshot::decode(&bytes).expect("the file this build wrote");
            let held: Vec<(Name<'static>, Option<Name<'static>>)> = read
                .blocks
                .iter()
                .map(|block| (block.name.clone(), block.forward.clone()))
                .collect();
            assert_eq!(held.len(), 2, "{held:?}");
            assert!(held.contains(&(name(EXAMPLE), None)));
            assert!(held.contains(&(name(&only), Some(suffix()))));

            // A new process, where the forward runs at epoch 0.
            let fresh = snapshot_cache();
            let restored = fresh
                .restore(read.clone(), Generation::INITIAL, &[forward()], || true)
                .expect("a load");
            assert_eq!(restored.filed, 2);
            let in_forward = CacheKey::within(name(&only), Class::IN, &forward());
            let found = fresh
                .get(&in_forward, RecordType::A, now)
                .expect("the name of the forward");
            assert_eq!(found.set().map(RecordSet::count), Some(2));
            assert!(
                fresh.get(&key(&only), RecordType::A, now).is_none(),
                "in the shared part"
            );

            // A process where the forward does not validate.
            let other = snapshot_cache();
            let restored = other
                .restore(read, Generation::INITIAL, &[], || true)
                .expect("a load");
            assert_eq!((restored.filed, restored.not_admitted), (1, 1));
        }

        /// The part of a forward holds a name outside its suffix where an alias of its answers
        /// leads there, and a snapshot of it reads back and loads into the part of the forward.
        /// Review found the reader refusing the whole file for it.
        #[test]
        fn a_snapshot_keeps_a_name_of_a_forward_outside_its_suffix() {
            let cache = snapshot_cache();
            let now = Instant::now();
            let outside = b"\x04host\x07example\x03net\x00";
            assert!(cache.insert(forward(), addresses(outside, 300, 1), Kept::UNCHECKED, now));
            let bytes = cache.write_snapshot(
                Generation::INITIAL,
                &[forward()],
                b"identity".to_vec(),
                Vec::new(),
                None,
            );
            let read = snapshot::decode(&bytes).expect("the file this build wrote");
            assert_eq!(read.blocks.len(), 1);
            assert_eq!(read.blocks[0].name, name(outside));
            assert_eq!(read.blocks[0].forward, Some(suffix()));
            let fresh = snapshot_cache();
            let restored = fresh
                .restore(read, Generation::INITIAL, &[forward()], || true)
                .expect("a load");
            assert_eq!(restored.filed, 1);
            let key = CacheKey::within(name(outside), Class::IN, &forward());
            assert!(fresh.get(&key, RecordType::A, now).is_some());
        }

        /// A key of a forward counts its suffix in the bytes it owns.
        #[test]
        fn a_key_of_a_forward_counts_its_suffix() {
            let key_of = |part: &Partition<'_>| CacheKey::within(name(EXAMPLE), Class::IN, part);
            assert_eq!(
                key_of(&forward()).heap_size(),
                key_of(&shared()).heap_size() + suffix().wire_len()
            );
        }
    }

    /// The map of a shard: what it is counted at, and when it grows.
    mod table {
        use super::*;

        /// One shard at `bytes`, for tests that read the map of that shard.
        fn one_shard(bytes: usize) -> Cache {
            Cache::with_shards(1, TtlLimits::default(), StaleLimits::OFF, bytes)
        }

        /// A short name, so that the bytes of a shard allow more names than its map has slots.
        fn short(n: usize) -> Vec<u8> {
            let label = format!("n{n}");
            let mut wire = vec![u8::try_from(label.len()).unwrap_or(u8::MAX)];
            wire.extend_from_slice(label.as_bytes());
            wire.push(0);
            wire
        }

        /// Ask for a name `times` times and store it, as a query does. Returns whether it was kept.
        fn churn(cache: &Cache, wire: &[u8], times: usize, now: Instant) -> bool {
            let key = key(wire);
            for _ in 0..times {
                cache.record(&key);
            }
            cache.insert(
                Generation::INITIAL,
                addresses(wire, 3_600, 1),
                Kept::UNCHECKED,
                now,
            )
        }

        /// The floor under what a shard's map occupies: the most slots its capacity has shown
        /// since the map last shrank. A removal can lower the capacity, but it frees nothing.
        struct Floor(usize);

        impl Floor {
            fn read(&mut self, cache: &Cache) {
                let shard = reading(&cache.shards[0]);
                self.0 = self.0.max(shard.map_capacity());
                assert!(
                    shard.accounted_bytes() >= shard.entry_bytes() + self.0 * shard::SLOT,
                    "the shard counts {} bytes, and its map alone holds {} slots of {} bytes",
                    shard.accounted_bytes(),
                    self.0,
                    shard::SLOT
                );
                assert!(shard.accounted_bytes() <= shard.budget());
            }
        }

        /// The map is counted at every slot it holds, tombstones included, after every write of
        /// a churn that evicts one name for each one it admits, and again after the budget
        /// shrinks. The count read the capacity of the map, which fell by one at each tombstone
        /// while the allocation stayed.
        #[test]
        fn the_map_is_counted_at_every_slot_it_holds() {
            let cache = one_shard(Cache::MIN_SHARD_BYTES);
            let now = Instant::now();
            let mut floor = Floor(0);
            for n in 0..3_000 {
                churn(&cache, &host(n), 3, now);
                floor.read(&cache);
            }
            cache.reload(
                TtlLimits::default(),
                StaleLimits::OFF,
                4 * Cache::MIN_SHARD_BYTES,
            );
            // A new budget hands the spare slots back, so the floor starts again from what the
            // map holds.
            floor = Floor(0);
            for n in 3_000..3_500 {
                churn(&cache, &host(n), 3, now);
                floor.read(&cache);
            }
            cache.reload(
                TtlLimits::default(),
                StaleLimits::OFF,
                Cache::MIN_SHARD_BYTES,
            );
            floor = Floor(0);
            for n in 3_500..6_500 {
                churn(&cache, &host(n), 3, now);
                floor.read(&cache);
            }
        }

        /// A shard at the floor keeps its names while it churns. Its map doubled once a
        /// tombstone took the last free slot, and eviction then took two thirds of the names to
        /// pay for the doubled map, for good.
        #[test]
        fn a_shard_keeps_its_names_while_it_churns() {
            let cache = one_shard(Cache::MIN_SHARD_BYTES);
            let now = Instant::now();
            let mut filled = 0;
            for n in 0..200 {
                churn(&cache, &host(n), 3, now);
                filled = filled.max(cache.len());
            }
            assert!(filled >= 25, "the shard filled to {filled} names");
            for n in 200..5_000 {
                churn(&cache, &host(n), 3, now);
                assert!(
                    cache.len() * 10 >= filled * 9,
                    "after {n} names the shard holds {} of the {filled} it filled to",
                    cache.len()
                );
            }
        }

        /// The map is counted at its buckets, and not at the names it can still take: a map
        /// for 56 names has 64 buckets, and one for 112 has 128. A removal leaves the count
        /// alone, because it frees nothing.
        #[test]
        fn a_map_is_counted_at_its_buckets() {
            let cache = one_shard(Cache::DEFAULT_BYTES);
            let now = Instant::now();
            let counted = || reading(&cache.shards[0]).counted_map_bytes();
            for n in 0..30 {
                assert!(churn(&cache, &host(n), 1, now));
            }
            assert_eq!(reading(&cache.shards[0]).map_capacity(), 56);
            // Each bucket holds a slot and a control byte, and a group of control bytes follows.
            assert_eq!(counted(), 64 * (shard::SLOT + 1) + 16);
            for n in 0..20 {
                let flushed = cache.flush(&tadoru_core::cached::Flush::Name(name(&host(n))));
                assert_eq!(flushed.answers, 1);
            }
            assert_eq!(counted(), 64 * (shard::SLOT + 1) + 16);
            for n in 30..80 {
                assert!(churn(&cache, &host(n), 1, now));
            }
            assert_eq!(cache.len(), 60);
            assert_eq!(counted(), 128 * (shard::SLOT + 1) + 16);
        }

        /// A name's type map is counted at every slot it held, after its types expire and a
        /// write sweeps them out, and the sweep leaves no tombstone to grow the map. The count
        /// read the capacity of the map, which a tombstone lowers while the allocation stays.
        #[test]
        fn a_name_counts_its_type_map_at_every_slot_it_held() {
            let cache = one_shard(Cache::DEFAULT_BYTES);
            let now = Instant::now();
            // Whether a removal leaves a tombstone depends on where the seed of each map puts the
            // types, so ten names, each with a map of its own seed.
            for name in 0..10 {
                let wire = host(name);
                let mut floor = 0;
                let read = |floor: &mut usize| {
                    let shard = reading(&cache.shards[0]);
                    let entry = shard.entry(&key(&wire)).expect("the name is held");
                    *floor = (*floor).max(entry.types.capacity());
                    let values: usize = entry
                        .types
                        .values()
                        .chain(entry.denial.as_ref())
                        .map(Cached::heap_size)
                        .sum();
                    let slot = size_of::<(RecordType, Cached)>();
                    assert!(
                        entry.heap_size() >= values + *floor * slot,
                        "the name counts {} bytes, its values {values}, and its map held {} slots",
                        entry.heap_size(),
                        *floor
                    );
                };
                for n in 0..28 {
                    assert!(deny_type(
                        &cache,
                        &wire,
                        RecordType::new(65_280 + n),
                        1,
                        now
                    ));
                    read(&mut floor);
                }
                assert_eq!(floor, 28);
                let later = now + Duration::from_secs(2);
                assert!(cache.insert(
                    Generation::INITIAL,
                    addresses(&wire, 300, 1),
                    Kept::UNCHECKED,
                    later
                ));
                read(&mut floor);
                // The address and 27 new types fill the 28 slots again. The sweep moved the types
                // into a map with no tombstone, so they fit without a resize.
                for n in 0..27 {
                    assert!(deny_type(
                        &cache,
                        &wire,
                        RecordType::new(65_000 + n),
                        1,
                        later
                    ));
                    read(&mut floor);
                }
                assert_eq!(floor, 28, "the map grew for its tombstones");
            }
        }

        /// std's table holds seven of each eight buckets, and one less than the count under
        /// eight. The count of the map reads its buckets from that.
        #[test]
        fn the_std_table_holds_seven_of_eight_buckets() {
            for (asked, slots) in [(1, 3), (4, 7), (8, 14), (29, 56), (57, 112)] {
                let map: HashMap<u64, u64> = HashMap::with_capacity(asked);
                assert_eq!(map.capacity(), slots, "a map for {asked}");
            }
        }

        /// Where the bytes allow more names than the map has slots, and the doubled map does not
        /// fit, the map is full: it keeps its size and the names it has, and a newcomer needs the
        /// place of a name it was asked for more often than. Where the doubled map fits, the
        /// same fill grows the map and keeps more names.
        #[test]
        fn a_map_too_dear_to_grow_is_full() {
            let now = Instant::now();
            let fill = |cache: &Cache| {
                for n in 0..200 {
                    churn(cache, &short(n), 3, now);
                }
            };

            let roomy = one_shard(96 * 1024);
            fill(&roomy);
            assert!(roomy.len() > 49, "the roomy shard holds {}", roomy.len());

            let cache = one_shard(48 * 1024);
            fill(&cache);
            // A map of 64 buckets holds 56 names, and the shard leaves an eighth of them free.
            assert_eq!(cache.len(), 49);
            assert!(reading(&cache.shards[0]).map_capacity() <= 56);
            let residents: Vec<Vec<u8>> = (0..200)
                .map(short)
                .filter(|wire| cache.get(&key(wire), RecordType::A, now).is_some())
                .collect();
            for wire in &residents {
                for _ in 0..10 {
                    cache.record(&key(wire));
                }
            }

            // The bytes fit, so what refuses a name asked for once is the map.
            let once = (200..400)
                .map(short)
                .find(|wire| cache.times_asked(&key(wire)) == 0)
                .expect("a name with no count yet");
            cache.record(&key(&once));
            let pricing = cache.pricing(Generation::INITIAL, &addresses(&once, 3_600, 1));
            assert!(
                pricing.accounted + pricing.cost <= pricing.budget,
                "{pricing:?}"
            );
            assert!(pricing.asks_the_rule(), "{pricing:?}");
            assert!(
                !churn(&cache, &once, 0, now),
                "a name asked for once took a place"
            );
            assert_eq!(cache.len(), 49);

            let wanted = short(401);
            let warmest = || {
                residents
                    .iter()
                    .map(|wire| cache.times_asked(&key(wire)))
                    .max()
                    .unwrap_or(0)
            };
            while cache.times_asked(&key(&wanted)) <= warmest() {
                cache.record(&key(&wanted));
            }
            assert!(
                churn(&cache, &wanted, 0, now),
                "the wanted name found no place"
            );
            assert_eq!(cache.len(), 49);
            assert!(reading(&cache.shards[0]).map_capacity() <= 56);
        }
    }

    /// A set in the cache is shared with the hits that read it. These tests hold what that changes:
    /// the bytes an entry counts, what a hit keeps when its entry changes or goes, and that no two
    /// entries share one set.
    mod shared_sets {
        use super::*;
        use std::sync::Weak;

        /// `host.example.test.`, 19 bytes on the wire.
        const HOST: &[u8] = b"\x04host\x07example\x04test\x00";

        /// The set a positive hit holds.
        fn shared(hit: &Hit) -> &Arc<RecordSet> {
            match &hit.value {
                Value::Positive(set) => set,
                other => panic!("not a set: {other:?}"),
            }
        }

        /// What the entries of the one shard of `cache` count, keys included.
        fn entry_bytes(cache: &Cache) -> usize {
            reading(&cache.shards[0]).entry_bytes()
        }

        /// Store `set` at `now` after one ask, as a query does.
        fn put(cache: &Cache, set: RecordSet, now: Instant) {
            cache.record(&key(HOST));
            assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
        }

        /// The bytes of an entry by hand, on a 64-bit target. The first table of types std
        /// allocates has 4 buckets of 64 bytes and a control byte each, and a group of 16 control
        /// bytes: 276. The block of the shared set holds the set (80 bytes) and its two counts
        /// (16): 96. The name is 19 bytes, and each payload slot 104. Before the set was shared,
        /// the slot of a type held the set inline: 4 buckets of 128 bytes and a control byte, and
        /// the group, made a table of 532, and no block. So one address counted 655 then.
        #[cfg(target_pointer_width = "64")]
        #[test]
        fn an_entry_counts_its_shared_set_once() {
            let now = Instant::now();
            let ttl = Ttl::new(3_600).unwrap();
            let one = |set: RecordSet| {
                let mut entry = NameEntry::default();
                entry.insert(Arc::new(set), stored(ttl, now, 0));
                entry.heap_size()
            };
            assert_eq!(one(addresses(HOST, 3_600, 1)), 276 + 96 + 19 + 104);
            assert_eq!(one(addresses(HOST, 3_600, 4)), 276 + 96 + 19 + 4 * 104);
            // The target of the alias is 11 bytes, the heap part of its payload.
            assert_eq!(one(alias(HOST, 3_600)), 276 + 96 + 19 + 104 + 11);
            // In a cache, the entry and its key: the name of the key is 19 bytes more.
            let cache = cache();
            put(&cache, addresses(HOST, 3_600, 1), now);
            assert_eq!(entry_bytes(&cache), 276 + 96 + 19 + 104 + 19);
        }

        /// The price a newcomer is weighed at is what its entry counts after the write, so the
        /// size limit reads one number before and after.
        #[test]
        fn the_price_of_a_set_is_what_its_entry_measures() {
            let now = Instant::now();
            for count in [1, 4, 20] {
                let cache = cache();
                let set = addresses(HOST, 3_600, count);
                let price = cache.pricing(Generation::INITIAL, &set);
                put(&cache, set, now);
                assert_eq!(price.kept, entry_bytes(&cache), "{count} addresses");
            }
        }

        /// Two reads of one entry hold one set: a hit copies no record. A stale read shares it as
        /// a fresh one does.
        #[test]
        fn two_hits_share_one_set() {
            let now = Instant::now();
            let cache = Cache::with_shards(
                1,
                TtlLimits::default(),
                StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
                Cache::DEFAULT_BYTES,
            );
            put(&cache, addresses(HOST, 10, 2), now);
            let first = cache.get(&key(HOST), RecordType::A, now).unwrap();
            let second = cache.get(&key(HOST), RecordType::A, now).unwrap();
            assert!(Arc::ptr_eq(shared(&first), shared(&second)));

            // Past its time to live, inside the stale window.
            let later = now + Duration::from_secs(20);
            assert!(cache.get(&key(HOST), RecordType::A, later).is_none());
            let stale = cache
                .get_or_stale(&key(HOST), RecordType::A, later, WALL)
                .unwrap();
            let again = cache
                .get_or_stale(&key(HOST), RecordType::A, later, WALL)
                .unwrap();
            assert_eq!(stale.freshness, Freshness::Stale);
            assert_eq!(stale.ttl, Ttl::new(30).unwrap(), "the stale answer TTL");
            assert!(Arc::ptr_eq(shared(&stale), shared(&again)));
            assert!(Arc::ptr_eq(shared(&stale), shared(&first)));
        }

        /// A flush while a hit holds the set: the entry and its bytes go at once, and the hit
        /// keeps its records until it drops them, which frees the set.
        #[test]
        fn a_flush_while_a_hit_holds_the_set() {
            let now = Instant::now();
            let baseline = cache().accounted_bytes();
            let cache = cache();
            put(&cache, addresses(HOST, 3_600, 2), now);
            let hit = cache.get(&key(HOST), RecordType::A, now).unwrap();
            let held: Weak<RecordSet> = Arc::downgrade(shared(&hit));
            // The control: before the flush the name is held and counted.
            assert!(cache.get(&key(HOST), RecordType::A, now).is_some());
            assert!(entry_bytes(&cache) > 0);
            assert!(cache.accounted_bytes() > baseline);

            assert_eq!(cache.flush(&tadoru_core::cached::Flush::All).answers, 1);
            assert_eq!(entry_bytes(&cache), 0);
            // The counting table of admission stays, as it does in an empty cache.
            assert_eq!(cache.accounted_bytes(), baseline);
            assert!(cache.get(&key(HOST), RecordType::A, now).is_none());
            assert_eq!(
                hit.set().unwrap().to_records(hit.ttl),
                addresses(HOST, 3_600, 2).to_records(Ttl::new(3_600).unwrap()),
                "the hit keeps what it read"
            );

            // A new set at the name leaves the old hit as it was.
            put(&cache, addresses(HOST, 3_600, 4), now);
            assert_eq!(hit.set().unwrap().count(), 2);
            assert!(held.upgrade().is_some(), "the hit holds the set");
            drop(hit);
            assert!(held.upgrade().is_none(), "the last holder freed the set");
        }

        /// A write that replaces an entry while a hit holds its set: the hit keeps the old
        /// records, the next read gets the new ones, the count is that of the new entry alone, and
        /// a claim with the old expiry does not claim the new entry.
        #[cfg(target_pointer_width = "64")]
        #[test]
        fn a_replacement_while_a_hit_holds_the_old_set() {
            let now = Instant::now();
            let cache = cache();
            put(&cache, addresses(HOST, 3_600, 1), now);
            let old = cache.get(&key(HOST), RecordType::A, now).unwrap();
            let held = Arc::downgrade(shared(&old));

            let later = now + Duration::from_secs(1);
            put(&cache, addresses(HOST, 3_600, 4), later);
            let new = cache.get(&key(HOST), RecordType::A, later).unwrap();
            assert_eq!(old.set().unwrap().count(), 1);
            assert_eq!(new.set().unwrap().count(), 4);
            assert!(!Arc::ptr_eq(shared(&old), shared(&new)));
            // The new entry alone, as `an_entry_counts_its_shared_set_once` gives it, and its key.
            assert_eq!(entry_bytes(&cache), 276 + 96 + 19 + 4 * 104 + 19);

            assert_ne!(old.expires_at, new.expires_at);
            assert!(!cache.claim(&key(HOST), RecordType::A, old.expires_at, later));
            assert!(cache.claim(&key(HOST), RecordType::A, new.expires_at, later));

            drop(old);
            assert!(
                held.upgrade().is_none(),
                "the old set went with its last hit"
            );
        }

        /// The same when the old set is stale: the stale hit keeps its records, its stale TTL and
        /// its freshness, and the next read is the new fresh set.
        #[test]
        fn a_replacement_while_a_stale_hit_holds_the_old_set() {
            let now = Instant::now();
            let cache = Cache::with_shards(
                1,
                TtlLimits::default(),
                StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
                Cache::DEFAULT_BYTES,
            );
            put(&cache, addresses(HOST, 10, 1), now);
            let later = now + Duration::from_secs(20);
            let stale = cache
                .get_or_stale(&key(HOST), RecordType::A, later, WALL)
                .unwrap();
            let held = Arc::downgrade(shared(&stale));
            put(&cache, addresses(HOST, 300, 3), later);
            let fresh = cache
                .get_or_stale(&key(HOST), RecordType::A, later, WALL)
                .unwrap();
            assert_eq!(stale.freshness, Freshness::Stale);
            assert_eq!(stale.ttl, Ttl::new(30).unwrap());
            assert_eq!(stale.set().unwrap().count(), 1);
            assert_eq!(fresh.freshness, Freshness::Fresh);
            assert_eq!(fresh.set().unwrap().count(), 3);
            assert!(!Arc::ptr_eq(shared(&stale), shared(&fresh)));
            drop(stale);
            assert!(held.upgrade().is_none());
        }

        /// A snapshot cloned and restored into two parts gives each entry a set of its own, so no
        /// allocation is counted twice. A snapshot that nothing else holds moves its sets in.
        #[cfg(target_pointer_width = "64")]
        #[test]
        fn a_cloned_snapshot_restores_a_set_of_its_own_into_each_part() {
            let now = Instant::now();
            let source = cache();
            put(&source, addresses(HOST, 3_600, 1), now);
            let bytes =
                source.write_snapshot(Generation::INITIAL, &[], Vec::new(), Vec::new(), None);
            let read = snapshot::decode(&bytes).unwrap();
            let copy = read.clone();
            let set_of = |snapshot: &snapshot::Snapshot| match &snapshot.blocks[0].values[0].held {
                snapshot::Held::Records(set) => Arc::as_ptr(set),
                other => panic!("not a set: {other:?}"),
            };
            assert_eq!(set_of(&read), set_of(&copy), "a clone shares the set");
            let copied = set_of(&copy);

            let cache = cache();
            let second = Generation::new(2);
            assert_eq!(
                cache
                    .restore(read, Generation::INITIAL, &[], || true)
                    .unwrap()
                    .filed,
                1
            );
            // The clone now holds its set alone, so it moves in.
            assert_eq!(cache.restore(copy, second, &[], || true).unwrap().filed, 1);

            let first = cache.get(&key(HOST), RecordType::A, now).unwrap();
            let other = CacheKey::new(name(HOST), Class::IN, second);
            let other = cache.get(&other, RecordType::A, now).unwrap();
            assert!(!Arc::ptr_eq(shared(&first), shared(&other)));
            assert_ne!(
                Arc::as_ptr(shared(&first)),
                copied,
                "the shared set was copied"
            );
            assert_eq!(
                Arc::as_ptr(shared(&other)),
                copied,
                "the set held alone moved"
            );
            assert_eq!(first.set(), other.set());
            // Two entries, each with its own block, as one address and its key count.
            assert_eq!(entry_bytes(&cache), 2 * (276 + 96 + 19 + 104 + 19));
        }

        /// A snapshot holds the sets it was made of, and not copies. A set the cache replaces
        /// while the snapshot lives stays allocated whole, outside the count of the cache, and
        /// the drop of the snapshot frees it.
        #[test]
        fn a_snapshot_keeps_a_replaced_set_until_it_is_dropped() {
            let now = Instant::now();
            let cache = cache();
            // Ten copies of one record: a set of one, with room for ten in its payload vector.
            let roomy = RecordSet::new(
                addresses(HOST, 3_600, 1)
                    .to_records(Ttl::new(3_600).unwrap())
                    .into_iter()
                    .cycle()
                    .take(10)
                    .collect(),
            )
            .unwrap();
            assert_eq!(roomy.count(), 1);
            let whole = roomy.heap_size();
            assert!(
                RecordSet::clone(&roomy).heap_size() < whole,
                "the set has spare room"
            );
            put(&cache, roomy, now);

            let taken = cache.snapshot_of(Generation::INITIAL, &[], Vec::new(), Vec::new(), None);
            let held = match &taken.blocks[0].values[0].held {
                snapshot::Held::Records(set) => {
                    assert_eq!(set.heap_size(), whole, "the set itself, and no copy");
                    Arc::downgrade(set)
                }
                other => panic!("not a set: {other:?}"),
            };
            put(&cache, addresses(HOST, 3_600, 2), now);
            let fresh = super::cache();
            put(&fresh, addresses(HOST, 3_600, 2), now);
            assert_eq!(
                entry_bytes(&cache),
                entry_bytes(&fresh),
                "the new entry alone"
            );
            assert!(held.upgrade().is_some(), "the snapshot keeps the old set");
            drop(taken);
            assert!(
                held.upgrade().is_none(),
                "the drop of the snapshot freed it"
            );
        }
    }
}
