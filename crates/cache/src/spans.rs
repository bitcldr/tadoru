//! The span store: the NSEC and NSEC3 records of denials that DNSSEC proved, kept by zone, so a
//! later name they deny can be answered without a query (RFC 8198).
//!
//! A span is one such record: the gap between its owner and its next name, and the types at its
//! owner. This module holds spans and finds them in order. It does not decide what they prove.
//! `resolver` runs its denial rules on the spans it reads, the same rules it runs on a reply, so one
//! copy of those rules and of the NSEC3 hash exists. See
//! `docs/07-dnssec-validation/03-denial-of-existence.md`.

use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as Atomic};
use std::time::{Duration, Instant};

use dns_proto::{HashedName, Name, Nsec3, Nsec3Hash, RData, RecordType, Ttl};
use tadoru_core::cached::{Flush, SpanTotals};
use tadoru_core::{Generation, RecordSet, Via};

use crate::{reading, writing};

/// The longest a span lives: 10800 seconds, the cap RFC 8198 section 5.4 recommends.
pub const MAX_SPAN_TTL: Ttl = match Ttl::new(10_800) {
    Some(ttl) => ttl,
    None => Ttl::ZERO,
};

/// The zones of one shard, by apex. One apex holds one zone per route.
type Apexes = HashMap<Name<'static>, Vec<Zone>>;

/// A name in the canonical order of RFC 4034 section 6.1, as the key of the NSEC spans.
///
/// A key of bytes cannot give that order. A label can hold any octet, the zero octet included, so
/// no separator makes the byte order of a joined name equal to the canonical order.
#[derive(Debug, Clone)]
struct Canonical(Name<'static>);

impl PartialEq for Canonical {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Canonical {}

impl PartialOrd for Canonical {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Canonical {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.canonical_cmp(&other.0)
    }
}

impl Canonical {
    /// The bytes the key accounts for.
    fn measure(&self) -> usize {
        size_of::<Self>() + self.0.wire_len()
    }
}

/// One record, as a set of one with its signatures inside it, and the moments it stops being
/// usable.
#[derive(Debug)]
struct Entry {
    set: RecordSet,
    /// The least of the lifetimes of [`Spans::fill`], on the monotonic clock.
    expires_at: Instant,
    /// The earliest Signature Expiration of the set, in serial time (RFC 1982). Each read compares
    /// it with the wall clock as well. A clock that moved forward since the fill ends the span
    /// there, and `expires_at` alone cannot see that.
    expiration: u32,
}

impl Entry {
    /// The entry of `set`, for at most `cap`, or `None` where the set has no signature or has no
    /// time left.
    fn of(set: &RecordSet, cap: Ttl, now: Instant, wall: u32) -> Option<Self> {
        // Serial time: the difference is read as a signed number, so a time past 2106 still
        // compares.
        let signed = set
            .signatures()
            .iter()
            .map(|rrsig| rrsig.signature_expiration().wrapping_sub(wall) as i32)
            .min()?;
        let signed = Ttl::new(u32::try_from(signed).ok()?)?;
        let left = cap.min(set.ttl()).min(signed);
        (left > Ttl::ZERO).then(|| Self {
            set: set.clone(),
            expires_at: now + Duration::from_secs(u64::from(left.seconds())),
            expiration: wall.wrapping_add(signed.seconds()),
        })
    }

    /// The whole seconds left at `now` and `wall`, or `None` where the entry ended by either clock.
    fn left(&self, now: Instant, wall: u32) -> Option<Ttl> {
        let clock = self.expires_at.checked_duration_since(now)?.as_secs();
        let signed = u64::try_from(self.expiration.wrapping_sub(wall) as i32).ok()?;
        let left = Ttl::new(u32::try_from(clock.min(signed)).ok()?)?;
        (left > Ttl::ZERO).then_some(left)
    }

    /// The bytes it accounts for with its key, whose own size is `key`.
    fn measure(&self, key: usize) -> usize {
        key + size_of::<Self>() + self.set.heap_size()
    }
}

/// The one NSEC3 chain of a zone, with the parameters every span in it shares.
#[derive(Debug)]
struct Chain {
    iterations: u16,
    salt: Box<[u8]>,
    /// By the hash of the owner, which is the order of the chain.
    spans: BTreeMap<HashedName, Entry>,
}

impl Chain {
    /// The bytes the chain accounts for.
    fn measure(&self) -> usize {
        let key = size_of::<HashedName>();
        self.salt.len()
            + self
                .spans
                .values()
                .map(|entry| entry.measure(key))
                .sum::<usize>()
    }
}

/// The spans of one signed zone, proven on one route.
#[derive(Debug)]
struct Zone {
    via: Via,
    /// The generation the spans were proven under (ADR-004). A read under another one misses, and
    /// a fill under a newer one replaces the zone.
    generation: Generation,
    /// The zone's SOA set with its signatures. A negative answer needs it (RFC 2308 section 6).
    soa: Option<Entry>,
    /// NSEC spans, in the canonical order.
    nsec: BTreeMap<Canonical, Entry>,
    nsec3: Option<Chain>,
    /// What the zone accounts for, its apex included, as of its last write.
    bytes: usize,
    /// The tick of the last read or write, for the choice of the zone to drop.
    last_used: AtomicU64,
}

impl Zone {
    fn new(via: Via, generation: Generation) -> Self {
        Self {
            via,
            generation,
            soa: None,
            nsec: BTreeMap::new(),
            nsec3: None,
            bytes: 0,
            last_used: AtomicU64::new(0),
        }
    }

    /// Whether the zone holds nothing, so it can go.
    fn is_empty(&self) -> bool {
        self.soa.is_none()
            && self.nsec.is_empty()
            && self
                .nsec3
                .as_ref()
                .is_none_or(|chain| chain.spans.is_empty())
    }

    /// Remove every entry that ended by either clock.
    fn drop_ended(&mut self, now: Instant, wall: u32) {
        let live = |entry: &Entry| entry.left(now, wall).is_some();
        self.soa = self.soa.take().filter(live);
        self.nsec.retain(|_, entry| live(entry));
        if let Some(chain) = &mut self.nsec3 {
            chain.spans.retain(|_, entry| live(entry));
        }
    }

    /// The bytes the zone accounts for, with an apex of `apex` bytes.
    fn measure(&self, apex: usize) -> usize {
        let via = match &self.via {
            Via::Upstream => 0,
            Via::Forward(name) | Via::Stub(name) => name.wire_len(),
        };
        let soa = self.soa.as_ref().map_or(0, |entry| entry.measure(0));
        let nsec: usize = self
            .nsec
            .iter()
            .map(|(key, entry)| entry.measure(key.measure()))
            .sum();
        let nsec3 = self.nsec3.as_ref().map_or(0, Chain::measure);
        size_of::<Self>() + apex + via + soa + nsec + nsec3
    }
}

/// The two clocks a span is judged by, and the tick eviction counts in. One value, as
/// `shard::Moment` is, because three arguments in a row are easy to pass in the wrong order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clocks {
    pub(crate) now: Instant,
    /// Seconds since 1970, as the signatures read them.
    pub(crate) wall: u32,
    pub(crate) tick: u64,
}

/// The spans of one proof that held, as [`Spans::fill`] takes them.
#[derive(Debug, Clone, Copy)]
pub struct Fill<'a> {
    /// The zone whose keys checked the proof.
    pub apex: &'a Name<'static>,
    /// The route the proof came by.
    pub via: &'a Via,
    /// The NSEC and NSEC3 sets the proof used, each with its signatures. Any other set, and any
    /// NSEC or NSEC3 set outside the zone, is not kept.
    pub sets: &'a [RecordSet],
    /// The SOA of the denial, with its signatures, where the proof had one.
    pub soa: Option<&'a RecordSet>,
    /// The lifetime of the proof: the least of what it used, the signatures and the keys included.
    pub ttl: Ttl,
}

/// One span as a read finds it.
#[derive(Debug, Clone, Copy)]
pub struct Span<'z> {
    /// The set of one record, with its signatures.
    pub set: &'z RecordSet,
    /// The whole seconds it has left. Never zero.
    pub left: Ttl,
}

/// The live spans of one zone, for one read.
#[derive(Debug)]
pub struct ZoneSpans<'z> {
    zone: &'z Zone,
    now: Instant,
    wall: u32,
}

impl<'z> ZoneSpans<'z> {
    /// The zone's SOA, where it holds one that has not ended.
    pub fn soa(&self) -> Option<Span<'z>> {
        self.zone.soa.as_ref().and_then(|entry| self.span(entry))
    }

    /// The NSEC span that can cover or match `name`: the greatest owner at or before it in the
    /// canonical order, or the last owner, which is the span that wraps. `None` where the zone
    /// holds no NSEC span, or that one span ended. An ended span is not passed over for an earlier
    /// one, because an earlier span cannot reach past it.
    pub fn nsec_at_or_before(&self, name: &Name<'_>) -> Option<Span<'z>> {
        let key = Canonical(name.clone().into_owned());
        let spans = &self.zone.nsec;
        let (_, entry) = spans
            .range(..=key)
            .next_back()
            .or_else(|| spans.last_key_value())?;
        self.span(entry)
    }

    /// The iterations and the salt of the zone's NSEC3 chain, where it holds a span. A chain of no
    /// span answers `None`, so a caller never hashes a name for nothing.
    pub fn nsec3_parameters(&self) -> Option<(u16, &'z [u8])> {
        self.zone
            .nsec3
            .as_ref()
            .filter(|chain| !chain.spans.is_empty())
            .map(|chain| (chain.iterations, &*chain.salt))
    }

    /// The NSEC3 span that can cover or match `hash`, on the terms of
    /// [`ZoneSpans::nsec_at_or_before`].
    pub fn nsec3_at_or_before(&self, hash: &HashedName) -> Option<Span<'z>> {
        let spans = &self.zone.nsec3.as_ref()?.spans;
        let (_, entry) = spans
            .range(..=*hash)
            .next_back()
            .or_else(|| spans.last_key_value())?;
        self.span(entry)
    }

    fn span(&self, entry: &'z Entry) -> Option<Span<'z>> {
        let left = entry.left(self.now, self.wall)?;
        Some(Span {
            set: &entry.set,
            left,
        })
    }
}

/// The record of an NSEC3 set that a zone at `apex` can use, and the hash its owner spells. The
/// algorithm is SHA-1, the flags are 0 or 1, the next hash is 20 octets, and the owner is one hash
/// label in front of the apex (RFC 5155 sections 3 and 8.2). `Link::of` in the NSEC3 proof of
/// `resolver` reads a set by the same rules, and a change here belongs there too.
fn usable_nsec3<'s>(
    set: &'s RecordSet,
    apex: &Name<'_>,
) -> Option<(&'s Nsec3<'static>, HashedName)> {
    let Some(RData::Nsec3(record)) = set.rdata().first() else {
        return None;
    };
    let known = record.hash_algorithm() == Nsec3Hash::SHA1
        && record.flags() <= 1
        && record.next_hashed_owner_name().len() == Nsec3::SHA1_LEN;
    Some((
        record,
        Nsec3::hashed_owner(set.name(), apex).filter(|_| known)?,
    ))
}

/// Whether an entry of `added` bytes, in place of one of `replaced`, keeps a zone of `held` bytes
/// inside `bound`. Where it does, `held` takes the change.
fn admit(held: &mut usize, replaced: usize, added: usize, bound: usize) -> bool {
    let next = held.saturating_sub(replaced) + added;
    let fits = next <= bound;
    if fits {
        *held = next;
    }
    fits
}

/// The store, beside the shards of answers in [`crate::Cache`].
#[derive(Debug)]
pub(crate) struct Spans {
    shards: Box<[RwLock<Apexes>]>,
    /// What every zone accounts for, across the shards.
    bytes: AtomicUsize,
    /// The bound of the whole store. One zone holds a quarter of it at most.
    budget: AtomicUsize,
    /// Seeded once, for the reason `Cache::hasher` is.
    hasher: RandomState,
}

impl Spans {
    /// Sixteen shards by apex. A read takes one read lock, as a hit of the answer cache does.
    const SHARDS: usize = 16;

    /// The smallest bound, so a zone's quarter still holds a real proof or two: an NSEC span
    /// with an RSA signature of 2048 bits accounts for about 500 bytes.
    pub(crate) const MIN_BYTES: usize = 64 * 1024;

    pub(crate) fn new(budget: usize) -> Self {
        Self {
            shards: (0..Self::SHARDS)
                .map(|_| RwLock::new(HashMap::new()))
                .collect(),
            bytes: AtomicUsize::new(0),
            budget: AtomicUsize::new(budget.max(Self::MIN_BYTES)),
            hasher: RandomState::new(),
        }
    }

    /// The bound of one zone.
    fn zone_budget(&self) -> usize {
        self.budget.load(Atomic::Relaxed) / 4
    }

    fn shard_for(&self, apex: &Name<'_>) -> &RwLock<Apexes> {
        let hash = self.hasher.hash_one(apex);
        &self.shards[(hash as usize) & (Self::SHARDS - 1)]
    }

    /// Keep the spans of one proof that held, under `generation`.
    ///
    /// A span lives the least of: the TTL of its record, the time left on its signatures, the
    /// proof's lifetime, the SOA TTL and the SOA MINIMUM of the reply (RFC 9077 section 3.4), the
    /// operator's `maximum`, and [`MAX_SPAN_TTL`].
    ///
    /// A fill under an older generation than the zone's is dropped, and one under a newer
    /// generation replaces the zone. A fill of no lifetime keeps nothing and changes nothing. The
    /// first usable NSEC3 record gives the fill its parameters, and a record of other parameters
    /// than the fill's is not kept. The first span of new parameters replaces the old chain whole,
    /// because a zone that changed its salt changed every hash. Each fill removes the ended entries
    /// of its zone. A span that takes its zone past a quarter of the store is not kept, and the
    /// spans the zone holds stay. The store past its bound drops the zone used least recently.
    ///
    /// Nothing here checks a signature or the iterations. The caller fills only from a proof that
    /// held, and a proof past the iteration bound of `resolver` never holds.
    pub(crate) fn fill(
        &self,
        generation: Generation,
        fill: &Fill<'_>,
        maximum: Ttl,
        clocks: Clocks,
    ) {
        let Clocks { now, wall, tick } = clocks;
        let apex = fill.apex;
        let soa = fill
            .soa
            .filter(|soa| soa.rtype() == RecordType::SOA && soa.name() == apex);
        let mut cap = fill.ttl.min(maximum).min(MAX_SPAN_TTL);
        if let Some(soa) = soa
            && let Some(RData::Soa(record)) = soa.rdata().first()
        {
            // A MINIMUM past the largest TTL is read as zero, as RFC 2181 section 8 reads a TTL.
            let minimum = Ttl::new(record.minimum).unwrap_or(Ttl::ZERO);
            cap = cap.min(soa.ttl()).min(minimum);
        }
        // A TTL of zero says not to keep the record (RFC 2181 section 8), as the answer cache
        // reads it.
        if cap == Ttl::ZERO {
            return;
        }

        let mut shard = writing(self.shard_for(apex));
        let zones = shard.entry(apex.clone()).or_default();
        let at = match zones.iter().position(|zone| zone.via == *fill.via) {
            Some(at) if zones[at].generation > generation => return,
            Some(at) if zones[at].generation < generation => {
                self.release(zones[at].bytes);
                zones[at] = Zone::new(fill.via.clone(), generation);
                at
            }
            Some(at) => at,
            None => {
                zones.push(Zone::new(fill.via.clone(), generation));
                zones.len() - 1
            }
        };
        let quarter = self.zone_budget();
        let zone = &mut zones[at];
        let before = zone.bytes;
        zone.drop_ended(now, wall);
        let mut held = zone.measure(apex.wire_len());

        if let Some(entry) = soa.and_then(|soa| Entry::of(soa, cap, now, wall)) {
            let replaced = zone.soa.as_ref().map_or(0, |old| old.measure(0));
            if admit(&mut held, replaced, entry.measure(0), quarter) {
                zone.soa = Some(entry);
            }
        }
        let parameters = fill
            .sets
            .iter()
            .filter(|set| !set.signatures().is_empty())
            .find_map(|set| usable_nsec3(set, apex))
            .map(|(record, _)| (record.iterations(), record.salt()));
        for set in fill.sets {
            match set.rdata().first() {
                Some(RData::Nsec(_)) if set.name().is_subdomain_of(apex) => {
                    let Some(entry) = Entry::of(set, cap, now, wall) else {
                        continue;
                    };
                    let key = Canonical(set.name().clone());
                    let replaced = zone
                        .nsec
                        .get(&key)
                        .map_or(0, |old| old.measure(key.measure()));
                    if admit(&mut held, replaced, entry.measure(key.measure()), quarter) {
                        zone.nsec.insert(key, entry);
                    }
                }
                Some(RData::Nsec3(_)) => {
                    let (Some((record, hash)), Some((iterations, salt))) =
                        (usable_nsec3(set, apex), parameters)
                    else {
                        continue;
                    };
                    if record.iterations() != iterations || record.salt() != salt {
                        continue;
                    }
                    let Some(entry) = Entry::of(set, cap, now, wall) else {
                        continue;
                    };
                    let key = size_of::<HashedName>();
                    let added = entry.measure(key);
                    match &mut zone.nsec3 {
                        Some(chain) if chain.iterations == iterations && *chain.salt == *salt => {
                            let replaced = chain.spans.get(&hash).map_or(0, |old| old.measure(key));
                            if admit(&mut held, replaced, added, quarter) {
                                chain.spans.insert(hash, entry);
                            }
                        }
                        // The first span of new parameters replaces the old chain, where the
                        // span and the salt fit. So a fill that keeps nothing loses nothing.
                        old => {
                            let replaced = old.as_ref().map_or(0, Chain::measure);
                            if admit(&mut held, replaced, salt.len() + added, quarter) {
                                *old = Some(Chain {
                                    iterations,
                                    salt: salt.into(),
                                    spans: BTreeMap::from([(hash, entry)]),
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        zone.bytes = zone.measure(apex.wire_len());
        zone.last_used.store(tick, Atomic::Relaxed);
        let after = zone.bytes;
        self.release(before);
        if zone.is_empty() {
            zones.remove(at);
        } else {
            self.bytes.fetch_add(after, Atomic::Relaxed);
        }
        if zones.is_empty() {
            shard.remove(apex);
        }
        drop(shard);
        self.trim();
    }

    /// Give back the bytes of a zone that left, or of a zone about to be measured again.
    fn release(&self, bytes: usize) {
        // The count only ever holds what a zone added, so this cannot go below zero. The update
        // saturates anyway, because a wrapped count would drop every zone at the next fill.
        let _ = self
            .bytes
            .fetch_update(Atomic::Relaxed, Atomic::Relaxed, |held| {
                Some(held.saturating_sub(bytes))
            });
    }

    /// Drop the zone used least recently until the store is inside its bound.
    ///
    /// A fill calls this after it lets go of its shard, so no thread holds one shard while it asks
    /// for another. A zone is dropped whole. Dropping one span would need its expiry order, and a
    /// second ordered map per zone costs more memory than the spans it saves.
    fn trim(&self) {
        while self.bytes.load(Atomic::Relaxed) > self.budget.load(Atomic::Relaxed) {
            let mut oldest: Option<(u64, usize, Name<'static>, Via)> = None;
            for (at, shard) in self.shards.iter().enumerate() {
                for (apex, zones) in reading(shard).iter() {
                    for zone in zones {
                        let used = zone.last_used.load(Atomic::Relaxed);
                        if oldest.as_ref().is_none_or(|(least, ..)| used < *least) {
                            oldest = Some((used, at, apex.clone(), zone.via.clone()));
                        }
                    }
                }
            }
            let Some((_, at, apex, via)) = oldest else {
                return;
            };
            self.remove_where(&self.shards[at], |held, zone| {
                *held == apex && zone.via == via
            });
        }
    }

    /// Remove every zone of one shard that `drop` names, and answer how many.
    fn remove_where(
        &self,
        shard: &RwLock<Apexes>,
        mut drop: impl FnMut(&Name<'static>, &Zone) -> bool,
    ) -> usize {
        let mut removed = 0;
        writing(shard).retain(|apex, zones| {
            zones.retain(|zone| {
                let gone = drop(apex, zone);
                if gone {
                    self.release(zone.bytes);
                    removed += 1;
                }
                !gone
            });
            !zones.is_empty()
        });
        removed
    }

    /// Read the zone at `apex` proven on `via` under `generation`, or `None` where the store holds
    /// none.
    pub(crate) fn read<R>(
        &self,
        apex: &Name<'static>,
        via: &Via,
        generation: Generation,
        clocks: Clocks,
        read: impl FnOnce(ZoneSpans<'_>) -> R,
    ) -> Option<R> {
        let Clocks { now, wall, tick } = clocks;
        let shard = reading(self.shard_for(apex));
        let zone = shard
            .get(apex)?
            .iter()
            .find(|zone| zone.via == *via && zone.generation == generation)?;
        zone.last_used.store(tick, Atomic::Relaxed);
        Some(read(ZoneSpans { zone, now, wall }))
    }

    /// Remove the zones a flush reaches, and answer how many (`06-advanced-cache/04-cache-api.md`).
    ///
    /// A flush of one name drops each zone whose apex is at or above the name, because any span of
    /// that zone can deny it. A flush of a name and the names below also drops every zone below
    /// the name. A flush of everything empties the store.
    pub(crate) fn flush(&self, flush: &Flush) -> usize {
        let name = match flush {
            Flush::All => {
                return self
                    .shards
                    .iter()
                    .map(|shard| self.remove_where(shard, |_, _| true))
                    .sum();
            }
            Flush::Name(name) | Flush::Below(name) => name,
        };
        let mut removed = 0;
        if matches!(flush, Flush::Below(_)) {
            for shard in &self.shards {
                removed += self.remove_where(shard, |apex, _| apex.is_subdomain_of(name));
            }
        }
        let mut owner = Some(name.clone());
        while let Some(apex) = owner {
            removed += self.remove_where(self.shard_for(&apex), |held, _| *held == apex);
            owner = apex.parent().map(Name::into_owned);
        }
        removed
    }

    /// Drop every zone proven on the route `via`, and answer how many. A reload that gives a stub
    /// a new chain store calls it, because the spans rest on the links of the old one.
    pub(crate) fn forget(&self, via: &Via) -> usize {
        self.shards
            .iter()
            .map(|shard| self.remove_where(shard, |_, zone| zone.via == *via))
            .sum()
    }

    /// Drop every zone of a generation other than `current`, and answer how many. A reload that
    /// moves the generation leaves those zones unreachable, and the store is small enough to walk.
    pub(crate) fn retire(&self, current: Generation) -> usize {
        self.shards
            .iter()
            .map(|shard| self.remove_where(shard, |_, zone| zone.generation != current))
            .sum()
    }

    /// Take a new bound, and drop what no longer fits: each zone past its new quarter, then the
    /// zones used least recently.
    pub(crate) fn set_budget(&self, budget: usize) {
        self.budget
            .store(budget.max(Self::MIN_BYTES), Atomic::Relaxed);
        let most = self.zone_budget();
        for shard in &self.shards {
            self.remove_where(shard, |_, zone| zone.bytes > most);
        }
        self.trim();
    }

    /// How many zones the store holds, on every route and of every generation.
    pub(crate) fn zones(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| reading(shard).values().map(Vec::len).sum::<usize>())
            .sum()
    }

    /// The zones of `current`, the zones of the other generations, and the bytes of both, in one
    /// pass. The bytes are the sum of each zone's, and each shard is read once, so its zones and its
    /// bytes agree. A fill in a shard that the pass already read is not in the count.
    pub(crate) fn totals(&self, current: Generation) -> SpanTotals {
        let mut totals = SpanTotals::default();
        for shard in &self.shards {
            for zone in reading(shard).values().flatten() {
                if zone.generation == current {
                    totals.zones += 1;
                } else {
                    totals.older += 1;
                }
                totals.bytes += zone.bytes;
            }
        }
        totals
    }

    /// Bytes the zones account for. An estimate that undercounts, as the answer cache's is.
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.bytes.load(Atomic::Relaxed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Algorithm, Class, Nsec, Record, Rrsig, Soa, TypeBitmap};

    /// The wall clock of every test, and a signature that ends a day after it.
    const WALL: u32 = 1_790_000_000;
    const DAY: u32 = 86_400;

    fn at(now: Instant, wall: u32, tick: u64) -> Clocks {
        Clocks { now, wall, tick }
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).unwrap()
    }

    /// `records` as one set, signed by `example.` until `expiration`.
    fn signed(records: Vec<Record<'static>>, expiration: u32) -> RecordSet {
        let set = RecordSet::new(records).unwrap();
        let labels = u8::try_from(set.name().label_count()).unwrap();
        let rrsig = Rrsig::new(
            set.rtype(),
            Algorithm::ECDSAP256SHA256,
            labels,
            set.ttl().seconds(),
            expiration,
            WALL - DAY,
            1,
            name("example."),
            vec![0; 64],
        );
        let signature = Record::new(
            set.name().clone(),
            Class::IN,
            set.ttl(),
            RData::Rrsig(rrsig),
        );
        set.with_signatures(vec![signature]).unwrap()
    }

    fn nsec(owner: &str, next: &str, seconds: u32) -> RecordSet {
        let rdata = RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(&[RecordType::A, RecordType::RRSIG]),
        });
        let record = Record::new(name(owner), Class::IN, ttl(seconds), rdata);
        signed(vec![record], WALL + DAY)
    }

    fn soa(minimum: u32, seconds: u32) -> RecordSet {
        let rdata = RData::Soa(Soa {
            mname: name("ns.example."),
            rname: name("admin.example."),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum,
        });
        let record = Record::new(name("example."), Class::IN, ttl(seconds), rdata);
        signed(vec![record], WALL + DAY)
    }

    /// Base32hex without padding, the owner label of an NSEC3 (RFC 5155 section 3.3).
    fn base32hex(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
        let mut out = String::new();
        let (mut buffer, mut bits) = (0u32, 0u32);
        for byte in bytes {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
            }
        }
        out
    }

    fn nsec3(owner: HashedName, next: HashedName, salt: &[u8]) -> RecordSet {
        let record = Nsec3::new(
            Nsec3Hash::SHA1,
            0,
            1,
            salt.to_vec(),
            next.to_vec(),
            TypeBitmap::from_types(&[RecordType::A]),
        )
        .unwrap();
        let owner = name(&format!("{}.example.", base32hex(&owner)));
        let record = Record::new(owner, Class::IN, ttl(3600), RData::Nsec3(record));
        signed(vec![record], WALL + DAY)
    }

    struct Store {
        spans: Spans,
        now: Instant,
        apex: Name<'static>,
    }

    impl Store {
        fn new(budget: usize) -> Self {
            Self {
                spans: Spans::new(budget),
                now: Instant::now(),
                apex: name("example."),
            }
        }

        fn fill_via(
            &self,
            via: &Via,
            generation: u64,
            sets: &[RecordSet],
            soa: Option<&RecordSet>,
            tick: u64,
        ) {
            let fill = Fill {
                apex: &self.apex,
                via,
                sets,
                soa,
                ttl: ttl(3600),
            };
            self.spans.fill(
                Generation::new(generation),
                &fill,
                ttl(86_400),
                at(self.now, WALL, tick),
            );
        }

        fn fill(&self, sets: &[RecordSet]) {
            self.fill_via(&Via::Upstream, 1, sets, None, 1);
        }

        /// The owner of the NSEC span a read finds for `asked`, `later` seconds on by the monotonic
        /// clock and `wall` seconds on by the wall clock.
        fn nsec_owner(&self, asked: &str, later: u64, wall: u32) -> Option<String> {
            let now = self.now + Duration::from_secs(later);
            self.spans
                .read(
                    &self.apex,
                    &Via::Upstream,
                    Generation::new(1),
                    at(now, WALL + wall, 2),
                    |zone| {
                        zone.nsec_at_or_before(&name(asked))
                            .map(|span| span.set.name().to_string())
                    },
                )
                .flatten()
        }
    }

    /// The span at or before the name answers, and a name before the first owner wraps to the last.
    #[test]
    fn a_read_finds_the_predecessor_or_the_wrap() {
        let store = Store::new(0);
        store.fill(&[
            nsec("b.example.", "d.example.", 3600),
            nsec("d.example.", "example.", 3600),
        ]);
        assert_eq!(
            store.nsec_owner("c.example.", 0, 0).as_deref(),
            Some("b.example.")
        );
        assert_eq!(
            store.nsec_owner("d.example.", 0, 0).as_deref(),
            Some("d.example.")
        );
        assert_eq!(
            store.nsec_owner("z.example.", 0, 0).as_deref(),
            Some("d.example.")
        );
        assert_eq!(
            store.nsec_owner("a.example.", 0, 0).as_deref(),
            Some("d.example."),
            "the wrap"
        );
        // A name below `b` sorts after it in the canonical order.
        assert_eq!(
            store.nsec_owner("x.b.example.", 0, 0).as_deref(),
            Some("b.example.")
        );
    }

    /// A span ends at the least of its lifetimes, by the monotonic clock or by the wall clock.
    #[test]
    fn a_span_ends_by_either_clock() {
        let store = Store::new(0);
        store.fill(&[nsec("b.example.", "d.example.", 600)]);
        assert!(store.nsec_owner("c.example.", 599, 0).is_some());
        assert!(
            store.nsec_owner("c.example.", 600, 0).is_none(),
            "the TTL ended"
        );
        assert!(
            store.nsec_owner("c.example.", 0, DAY).is_none(),
            "the signature ended"
        );
        assert!(store.nsec_owner("c.example.", 0, DAY - 1).is_some());
    }

    /// The SOA TTL and MINIMUM cap the spans, and so does `MAX_SPAN_TTL`.
    #[test]
    fn the_soa_and_the_cap_bound_a_span() {
        let store = Store::new(0);
        let zone_soa = soa(300, 3600);
        store.fill_via(
            &Via::Upstream,
            1,
            &[nsec("b.example.", "d.example.", 3600)],
            Some(&zone_soa),
            1,
        );
        assert!(store.nsec_owner("c.example.", 299, 0).is_some());
        assert!(
            store.nsec_owner("c.example.", 300, 0).is_none(),
            "the SOA MINIMUM"
        );

        let store = Store::new(0);
        let fill = Fill {
            apex: &store.apex,
            via: &Via::Upstream,
            sets: &[nsec("b.example.", "d.example.", 86_400)],
            soa: None,
            ttl: ttl(86_400),
        };
        store.spans.fill(
            Generation::new(1),
            &fill,
            ttl(86_400),
            at(store.now, WALL, 1),
        );
        let most = u64::from(MAX_SPAN_TTL.seconds());
        assert!(store.nsec_owner("c.example.", most - 1, 0).is_some());
        assert!(
            store.nsec_owner("c.example.", most, 0).is_none(),
            "MAX_SPAN_TTL"
        );
    }

    /// A set with no signature, an NSEC outside the zone and an NSEC3 of another zone are not
    /// kept, so the zone holds nothing and goes.
    #[test]
    fn what_the_zone_cannot_use_is_not_kept() {
        let store = Store::new(0);
        let bare =
            RecordSet::new(nsec("b.example.", "d.example.", 3600).to_records(ttl(3600))).unwrap();
        let outside = nsec("b.example.net.", "d.example.net.", 3600);
        let mut other = nsec3([1; 20], [2; 20], b"");
        other = {
            let records = other.to_records(ttl(3600));
            let moved = records
                .into_iter()
                .map(|record| Record {
                    name: name(&format!("{}.other.", base32hex(&[1; 20]))),
                    ..record
                })
                .collect();
            RecordSet::new(moved).unwrap()
        };
        store.fill(&[bare, outside, other]);
        assert_eq!(store.spans.zones(), 0);
        assert_eq!(store.spans.accounted_bytes(), 0);
    }

    /// A read under another generation misses. A fill under an older one is dropped, and a fill
    /// under a newer one replaces the zone.
    #[test]
    fn the_generation_decides_what_a_fill_and_a_read_see() {
        let store = Store::new(0);
        store.fill_via(
            &Via::Upstream,
            2,
            &[nsec("b.example.", "d.example.", 3600)],
            None,
            1,
        );
        assert!(
            store.nsec_owner("c.example.", 0, 0).is_none(),
            "another generation"
        );

        store.fill_via(
            &Via::Upstream,
            1,
            &[nsec("m.example.", "p.example.", 3600)],
            None,
            1,
        );
        let read = |generation: u64, asked: &str| {
            store
                .spans
                .read(
                    &store.apex,
                    &Via::Upstream,
                    Generation::new(generation),
                    at(store.now, WALL, 2),
                    |zone| {
                        zone.nsec_at_or_before(&name(asked))
                            .map(|span| span.set.name().to_string())
                    },
                )
                .flatten()
        };
        assert_eq!(
            read(2, "n.example.").as_deref(),
            Some("b.example."),
            "the older fill was dropped"
        );

        store.fill_via(
            &Via::Upstream,
            3,
            &[nsec("m.example.", "p.example.", 3600)],
            None,
            1,
        );
        assert_eq!(
            read(3, "c.example.").as_deref(),
            Some("m.example."),
            "the old spans went"
        );
        assert_eq!(read(2, "c.example."), None);
        assert_eq!(store.spans.zones(), 1);
    }

    /// Two routes to one apex keep two zones, and neither reads the other's spans.
    #[test]
    fn a_route_reads_only_its_own_spans() {
        let store = Store::new(0);
        let forward = Via::Forward(name("corp.example."));
        store.fill_via(
            &forward,
            1,
            &[nsec("b.example.", "d.example.", 3600)],
            None,
            1,
        );
        assert!(store.nsec_owner("c.example.", 0, 0).is_none());
        let found = store.spans.read(
            &store.apex,
            &forward,
            Generation::new(1),
            at(store.now, WALL, 2),
            |zone| zone.nsec_at_or_before(&name("c.example.")).is_some(),
        );
        assert_eq!(found, Some(true));
        store.fill(&[nsec("x.example.", "example.", 3600)]);
        assert_eq!(store.spans.zones(), 2);
    }

    /// A stub and a forward at one apex are two routes, so they keep two zones, and the zone of a
    /// stub accounts for the name of its route as the zone of a forward does.
    #[test]
    fn a_stub_and_a_forward_at_one_name_keep_two_zones() {
        let accounted = |via: &Via| {
            let store = Store::new(0);
            store.fill_via(via, 1, &[nsec("b.example.", "d.example.", 3600)], None, 1);
            store.spans.accounted_bytes()
        };
        let route = name("corp.example.");
        let stub = accounted(&Via::Stub(route.clone()));
        assert_eq!(stub, accounted(&Via::Forward(route.clone())));
        assert_eq!(stub, accounted(&Via::Upstream) + route.wire_len());
        let store = Store::new(0);
        let nsec = [nsec("b.example.", "d.example.", 3600)];
        store.fill_via(&Via::Stub(route.clone()), 1, &nsec, None, 1);
        store.fill_via(&Via::Forward(route.clone()), 1, &nsec, None, 1);
        assert_eq!(store.spans.zones(), 2);
    }

    /// The NSEC3 spans are ordered by hash, with the wrap, and a chain of other parameters
    /// replaces the old one whole. One fill keeps one set of parameters.
    #[test]
    fn nsec3_spans_are_found_by_hash() {
        let store = Store::new(0);
        store.fill(&[
            nsec3([0x10; 20], [0x20; 20], b"ab"),
            nsec3([0x20; 20], [0x10; 20], b"ab"),
        ]);
        let at = |hash: HashedName| {
            store
                .spans
                .read(
                    &store.apex,
                    &Via::Upstream,
                    Generation::new(1),
                    at(store.now, WALL, 2),
                    |zone| {
                        let parameters = zone
                            .nsec3_parameters()
                            .map(|(iterations, salt)| (iterations, salt.to_vec()));
                        let owner = zone.nsec3_at_or_before(&hash).and_then(|span| {
                            Nsec3::hashed_owner(span.set.name(), &name("example."))
                        });
                        (parameters, owner)
                    },
                )
                .unwrap()
        };
        assert_eq!(
            at([0x15; 20]),
            (Some((1, b"ab".to_vec())), Some([0x10; 20]))
        );
        assert_eq!(at([0x20; 20]).1, Some([0x20; 20]));
        assert_eq!(at([0x05; 20]).1, Some([0x20; 20]), "the wrap");

        store.fill(&[nsec3([0x30; 20], [0x40; 20], b"cd")]);
        assert_eq!(
            at([0x15; 20]),
            (Some((1, b"cd".to_vec())), Some([0x30; 20])),
            "the old chain went"
        );

        // The first record gives the fill its parameters, and a record of others is not kept.
        store.fill(&[
            nsec3([0x50; 20], [0x60; 20], b"cd"),
            nsec3([0x60; 20], [0x70; 20], b"ef"),
            nsec3([0x70; 20], [0x30; 20], b"cd"),
        ]);
        assert_eq!(at([0x35; 20]).1, Some([0x30; 20]), "the chain stays");
        assert_eq!(
            at([0x65; 20]).1,
            Some([0x50; 20]),
            "the other salt was not kept"
        );
        assert_eq!(at([0x75; 20]).1, Some([0x70; 20]));

        // A fill of no lifetime keeps no span, so it does not replace the chain.
        store.fill_via(
            &Via::Upstream,
            1,
            &[nsec3([0x80; 20], [0x90; 20], b"ef")],
            Some(&soa(0, 3600)),
            1,
        );
        assert_eq!(
            at([0x35; 20]),
            (Some((1, b"cd".to_vec())), Some([0x30; 20])),
            "the chain stays"
        );
    }

    /// A span that takes its zone past a quarter of the store is not kept, and the spans the zone
    /// proved before stay.
    #[test]
    fn a_zone_at_its_quarter_keeps_what_it_proved() {
        let store = Store::new(0);
        let spans_of = |from: usize, to: usize| -> Vec<RecordSet> {
            (from..to)
                .map(|index| {
                    nsec(
                        &format!("n{index:03}.example."),
                        &format!("n{index:03}a.example."),
                        3600,
                    )
                })
                .collect()
        };
        store.fill(&spans_of(0, 200));
        assert_eq!(store.spans.zones(), 1);
        let full = store.spans.accounted_bytes();
        assert!(full <= Spans::MIN_BYTES / 4, "inside the quarter");
        assert_eq!(
            store.nsec_owner("n000a.example.", 0, 0).as_deref(),
            Some("n000.example.")
        );
        assert_ne!(
            store.nsec_owner("n199a.example.", 0, 0).as_deref(),
            Some("n199.example."),
            "the last span did not fit"
        );

        store.fill(&spans_of(300, 301));
        assert_eq!(store.spans.accounted_bytes(), full, "a new span is refused");
        assert_eq!(
            store.nsec_owner("n000a.example.", 0, 0).as_deref(),
            Some("n000.example."),
            "the old spans stay"
        );
        store.fill(&spans_of(0, 1));
        assert_eq!(
            store.spans.accounted_bytes(),
            full,
            "a span in place of one of its size fits"
        );
        store.fill(&[nsec3([1; 20], [2; 20], &[7; 255])]);
        assert_eq!(
            store.spans.accounted_bytes(),
            full,
            "a new chain passes the bound with its salt"
        );
    }

    /// A smaller bound drops each zone past its new quarter, then the zones used least recently.
    #[test]
    fn a_smaller_bound_drops_the_large_zones_then_the_oldest() {
        let spans = Spans::new(8 * Spans::MIN_BYTES);
        let now = Instant::now();
        let fill = |apex: &str, count: usize, tick: u64| {
            let apex = name(apex);
            let sets: Vec<RecordSet> = (0..count)
                .map(|index| {
                    nsec(
                        &format!("n{index:03}.{apex}"),
                        &format!("n{index:03}a.{apex}"),
                        3600,
                    )
                })
                .collect();
            let fill = Fill {
                apex: &apex,
                via: &Via::Upstream,
                sets: &sets,
                soa: None,
                ttl: ttl(3600),
            };
            spans.fill(Generation::new(1), &fill, ttl(86_400), at(now, WALL, tick));
        };
        let small: Vec<String> = (0..12).map(|index| format!("s{index:02}.test.")).collect();
        for (tick, apex) in (1..).zip(&small) {
            fill(apex, 20, tick);
        }
        let small_bytes = spans.accounted_bytes();
        fill("big.test.", 100, 13);
        let big_bytes = spans.accounted_bytes() - small_bytes;
        assert_eq!(spans.zones(), 13);
        assert!(big_bytes > Spans::MIN_BYTES / 4, "past the new quarter");
        assert!(small_bytes > Spans::MIN_BYTES, "past the new bound");
        let kept = |apex: &str, tick: u64| {
            spans
                .read(
                    &name(apex),
                    &Via::Upstream,
                    Generation::new(1),
                    at(now, WALL, tick),
                    |_| (),
                )
                .is_some()
        };
        // Read the first small zone, so the second is the one used least recently.
        assert!(kept("s00.test.", 14));

        spans.set_budget(Spans::MIN_BYTES);
        assert!(spans.accounted_bytes() <= Spans::MIN_BYTES);
        assert!(!kept("big.test.", 15), "the zone past its quarter went");
        assert!(kept("s00.test.", 15), "the zone read last stays");
        assert!(!kept("s01.test.", 15), "the zone used least recently went");
    }

    /// A flush of a name drops the zones at and above it, a flush below it also drops the zones
    /// under it, and a flush of everything empties the store. A retire keeps one generation.
    #[test]
    fn a_flush_and_a_retire_drop_the_zones_they_reach() {
        let spans = Spans::new(0);
        let now = Instant::now();
        let zone_at = |apex: &str, generation: u64| {
            let apex = name(apex);
            let records = nsec("b.example.", "d.example.", 3600).to_records(ttl(3600));
            let moved: Vec<Record<'static>> = records
                .into_iter()
                .map(|record| Record {
                    name: apex.clone(),
                    ..record
                })
                .collect();
            let set = signed(moved, WALL + DAY);
            let fill = Fill {
                apex: &apex,
                via: &Via::Upstream,
                sets: std::slice::from_ref(&set),
                soa: None,
                ttl: ttl(3600),
            };
            spans.fill(
                Generation::new(generation),
                &fill,
                ttl(86_400),
                at(now, WALL, 1),
            );
        };
        let every = || {
            for apex in [".", "com.", "example.com.", "a.example.com.", "net."] {
                zone_at(apex, 1);
            }
        };
        every();
        assert_eq!(spans.zones(), 5);
        assert_eq!(
            spans.flush(&Flush::Name(name("www.example.com."))),
            3,
            "the root, com and example.com"
        );
        assert_eq!(spans.zones(), 2);

        spans.flush(&Flush::All);
        every();
        assert_eq!(
            spans.flush(&Flush::Below(name("example.com."))),
            4,
            "and a.example.com"
        );
        assert_eq!(spans.flush(&Flush::All), 1);
        assert_eq!(spans.zones(), 0);
        assert_eq!(spans.accounted_bytes(), 0);

        zone_at("com.", 1);
        zone_at("net.", 2);
        assert_eq!(spans.retire(Generation::new(2)), 1);
        assert_eq!(spans.zones(), 1);
    }
}
