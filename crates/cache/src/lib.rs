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

mod held;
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

pub use held::Visit;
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
mod tests;
