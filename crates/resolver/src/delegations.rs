//! The delegations the walk has learned, bounded.
//!
//! A map from the apex of a zone to its [`Delegation`], which is step 2 of the walk: find the
//! closest zone at or above a name whose servers are known. It is apart from the answer cache,
//! because nothing in it is ever served to a client and it is trusted by rank rather than by
//! arrival. See `docs/05-recursive-resolver/01-iterative-resolution.md`.
//!
//! A hostile namespace writes into this store, because any zone can answer with a referral to a
//! zone below it. So the store has a byte budget and two counts per entry, and a delegation that
//! breaks one is refused rather than stored.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use std::net::IpAddr;

use dns_proto::{Class, Name, RData, RecordType};

use tadoru_core::RecordSet;
use tadoru_core::cached::{BelowNames, Cut, CutServer, CutTotals, Flush};

use crate::delegation::{Delegation, Known, Signer, Source};

/// How many entries an eviction looks at before choosing one. The answer cache uses the same
/// number for the same reason: close to the true choice, at a constant cost, and without the
/// global order that a global lock would need.
const SAMPLE: usize = 8;

/// How much of a shard one delegation may occupy, as a divisor of its budget. The counts below
/// bound one delegation already, and this is what keeps a shard of the smallest size able to
/// hold several of the largest.
const LARGEST_SHARE: usize = 8;

/// The zones the walk knows the servers of.
#[derive(Debug)]
pub struct Delegations {
    shards: Vec<RwLock<Shard>>,
    /// Where the entries' timestamps count from, so a use can be stored in an atomic.
    origin: Instant,
    /// Seeded once, per store, and randomly. The choice of shard is otherwise a function anybody
    /// can compute, and a namespace built to land on one shard turns the store back into one lock.
    hasher: RandomState,
    /// The budget it was built with, which is what the caller compares a new setting against.
    bytes: usize,
    /// The turns of every zone the store does not hold, together. Such a zone is rare, and one
    /// counter for all of them still gives each one explore turns.
    unheld_turns: AtomicU64,
}

impl Delegations {
    /// The most servers one delegation may name.
    ///
    /// The root names 13, and no top-level domain names more. Twenty is past any zone somebody
    /// runs, and each server past it is an address lookup the walk can be made to spend. A
    /// referral naming more is refused whole rather than cut, because which servers to keep would
    /// be the order of the section, and the sender chooses that.
    pub const MAX_SERVERS: usize = 20;

    /// The most addresses one server may carry, over both families together.
    ///
    /// A name server has one or two addresses in each family. Sixteen leaves room for an anycast
    /// operator that publishes several, and it stops a referral from turning one server into two
    /// hundred addresses the walk tries one after another.
    pub const MAX_ADDRESSES: usize = 16;

    /// What the store may account for, in bytes, when nobody says otherwise.
    ///
    /// A delegation to one server with its glue accounts for about 600 bytes, measured when this
    /// was written. So 8 mebibytes holds more than ten thousand such zones, which is far more than a
    /// homelab visits in a day, and it is a small part of the smallest machine this server
    /// targets. The answer cache holds eight times as much, because its entries are what a client
    /// reads.
    pub const DEFAULT_BYTES: usize = 8 * 1024 * 1024;

    /// The longest a failed zone is remembered, however often it failed. RFC 9520 section 3.2
    /// sets five minutes as the most.
    pub const MOST_FAILURE: Duration = Duration::from_secs(300);

    /// The smallest budget a shard is given.
    ///
    /// The two counts above bound the largest delegation the store takes, and a test builds it:
    /// twenty servers with names of 255 octets and sixteen addresses each, about 54 kibibytes. A
    /// shard of this size holds [`LARGEST_SHARE`] of them, so a small budget still stores every
    /// delegation the counts allow.
    const MIN_SHARD_BYTES: usize = 512 * 1024;

    /// The shard count when the machine cannot say how many cores it has.
    const FALLBACK_SHARDS: usize = 8;

    /// A store sized for this machine, with `bytes` to spend.
    ///
    /// The shard count follows the cores, as the answer cache's does, and for the same reason: it
    /// is a property of the machine rather than a preference.
    pub fn new(bytes: usize) -> Self {
        let cores = std::thread::available_parallelism()
            .map_or(Self::FALLBACK_SHARDS, std::num::NonZeroUsize::get);
        Self::with_shards(cores.next_power_of_two(), bytes)
    }

    /// A store of one shard with `bytes` to spend, or the smallest shard where `bytes` is less, so
    /// what it accounts for is the bound its owner says. The walk of a stub keeps one of its own.
    pub(crate) fn single(bytes: usize) -> Self {
        Self::with_shards(1, bytes)
    }

    /// The same, with the shard count named. Private, because only a test needs a number it can
    /// reason about.
    ///
    /// Fewer shards than asked for where the budget cannot give each one the smallest share. Every
    /// shard gets at least [`Self::MIN_SHARD_BYTES`], so 32 shards of a budget of 8 mebibytes spent
    /// 16. The total stays at `bytes`, or at one smallest shard where `bytes` is less than that.
    /// Found by review.
    fn with_shards(shards: usize, bytes: usize) -> Self {
        let fit = (bytes / Self::MIN_SHARD_BYTES).max(1);
        let fit = 1 << (usize::BITS - 1 - fit.leading_zeros());
        let shards = shards.max(1).next_power_of_two().min(fit);
        let budget = (bytes / shards).max(Self::MIN_SHARD_BYTES);
        Self {
            shards: (0..shards)
                .map(|_| RwLock::new(Shard::new(budget)))
                .collect(),
            origin: Instant::now(),
            hasher: RandomState::new(),
            bytes,
            unheld_turns: AtomicU64::new(0),
        }
    }

    /// The budget this store was built with.
    pub fn budget(&self) -> usize {
        self.bytes
    }

    /// Store what a reply from a server of `told_by` taught about one zone, merged with what is
    /// held for it.
    ///
    /// `now` is when the reply arrived. The merge is [`Delegation::absorb`], which holds the
    /// ranking rule, and `told_by` is what the rank is checked against. A referral comes from a
    /// zone strictly above the apex. A zone's own NS set, at the `Zone` rank or from an answer,
    /// comes from that zone and from no other. Glue is at or below the apex. So a server can put
    /// nothing in the store about a zone it does not hold, and a caller that passes the reply of
    /// one zone as another's is refused here rather than trusted. Review asked for the check at
    /// this boundary as well as in the reader.
    ///
    /// Answers whether the delegation is held afterwards. A delegation past one of the counts, or
    /// past its share of a shard, is refused. So is one that nobody can use once it is merged. One that was stored and then chosen by the eviction
    /// it caused is not held either.
    pub fn insert(&self, delegation: Delegation, told_by: &Name<'_>, now: Instant) -> bool {
        if !within_counts(&delegation) || !told_by_its_zone(&delegation, told_by) {
            return false;
        }
        let tick = self.tick(now);
        let mut shard = self.write(delegation.apex());
        shard.put(delegation, now, tick)
    }

    /// The deepest zone at or above this name whose servers are known and usable, for a question
    /// of this type.
    ///
    /// A DS record lives in the parent zone (RFC 4035 section 3.1.4.1). So a DS question for
    /// `example.com` starts one label up and goes to the servers of `com`. The root has no parent,
    /// and a DS question for it starts at the root.
    ///
    /// What is returned has its dead address sets left out. A zone whose delegation cannot be used
    /// is passed over, and the walk asks its parent again. [`Delegation::live`] says which those
    /// are.
    pub fn closest(&self, name: &Name<'_>, qtype: RecordType, now: Instant) -> Option<Delegation> {
        let start = match qtype == RecordType::DS {
            true => name.parent().unwrap_or_else(|| name.clone()),
            false => name.clone(),
        };
        let tick = self.tick(now);
        // An owned name per label, because the map is keyed by owned names and a borrowed one is a
        // different type to it. At most 127 of them, on a step that then waits for the network.
        let mut at: Name<'static> = start.into_owned();
        loop {
            if let Some(delegation) = self.read(&at).usable(&at, now, tick) {
                return Some(delegation);
            }
            let up = at.parent()?.into_owned();
            at = up;
        }
    }

    /// Keep the address of a server named outside the zone at `apex`, which a lookup found.
    ///
    /// Such a server has no glue, because an address for a name outside the zone is another zone's
    /// data. So the walk resolves it by name, and without this it resolves it again on every walk
    /// into the zone. `answered_by` is the zone whose server answered the lookup. The address has to
    /// be owned by a name inside that zone, the zone has to have answered with AA set, and the set
    /// is stored at the `Answer` rank, which is what it is. The zone at `apex` has nothing to do
    /// with the address, so it cannot plant one: the NS set has to name the server, and the check
    /// is against the zone that answered. `insert` keeps its own rule, that a zone's reply carries
    /// addresses only at or below its apex.
    ///
    /// Answers whether the address is held afterwards. Nothing is stored for a zone the store does
    /// not hold, or past the counts or the share of a shard.
    pub fn keep_address(
        &self,
        apex: &Name<'_>,
        address: Known<RecordSet>,
        answered_by: &Name<'_>,
        now: Instant,
    ) -> bool {
        let set = address.value();
        let owner = set.name();
        let family = set.rtype() == RecordType::A || set.rtype() == RecordType::AAAA;
        let answered = owner.is_subdomain_of(answered_by) && address.source() == Source::Answer;
        if !family || set.class() != Class::IN || !answered || owner.is_subdomain_of(apex) {
            return false;
        }
        let apex = apex.clone().into_owned();
        let mut shard = self.write(&apex);
        shard.put_address(&apex, address, now)
    }

    /// Remember that every server of the zone at `apex` failed, from `now` on.
    ///
    /// RFC 9520 section 3.2 has a resolver remember a failure rather than repeat it. The answer
    /// cache remembers the failed question, and this remembers the zone, so a second name in a
    /// broken zone costs no query either. Without it, one zone whose servers are all down costs a
    /// timeout per name a client asks about. A zone the store does not hold is not remembered,
    /// because the walk reaches such a zone only through a referral it could not store.
    ///
    /// The mark lasts `least` the first time, and twice as long on each repeat, never past
    /// [`Self::MOST_FAILURE`]. That is the backoff section 3.2 recommends. A useful reply from the
    /// zone, which [`Self::answered`] records, starts the count again. Answers how long the mark
    /// lasts, or `None` where nothing was marked.
    ///
    /// `servers` is the NS set the walk asked. The mark is made only where the store still holds
    /// that set, so a walk that started before a new referral arrived cannot mark the servers the
    /// new one names. Found by review.
    pub fn fail(
        &self,
        apex: &Name<'_>,
        servers: &RecordSet,
        now: Instant,
        least: Duration,
    ) -> Option<Duration> {
        let apex = apex.clone().into_owned();
        let shard = self.read(&apex);
        let held = shard.zones.get(&apex)?;
        if !same_servers(held.delegation.servers().value(), servers) {
            return None;
        }
        let repeats = held.repeats.fetch_add(1, Ordering::Relaxed).min(16);
        let lasts = least.saturating_mul(1 << repeats).min(Self::MOST_FAILURE);
        // The later end wins. Two resolutions that fail at once each count a repeat, and the one
        // that stored last otherwise set the shorter mark. Found by review.
        held.failed
            .fetch_max(self.tick(now + lasts).max(1), Ordering::Relaxed);
        Some(lasts)
    }

    /// Record that a server of the zone at `apex` gave a useful reply, so the next failure of the
    /// zone is a first one again.
    pub fn answered(&self, apex: &Name<'_>) {
        let apex = apex.clone().into_owned();
        if let Some(held) = self.read(&apex).zones.get(&apex)
            && held.repeats.load(Ordering::Relaxed) > 0
        {
            held.repeats.store(0, Ordering::Relaxed);
        }
    }

    /// The deepest zone at or below `closest` that holds `name` and is failing at `now`.
    ///
    /// RFC 9520 section 3.3 has a resolver keep away from the parent of a zone whose servers are
    /// all down, and from every other ancestor. The mark stays on the store's entry for the zone
    /// after its delegation dies. Then the closest zone the store knows is the parent, and asking
    /// it about a name in the failed zone is the flood the rule forbids. So a name inside a failed
    /// zone fails at once, whatever zone the walk would start from. A zone above `closest` is not
    /// read. The walk asks `closest` and nothing above it, so a failure above cannot be sent to.
    pub fn failing_zone(
        &self,
        name: &Name<'_>,
        closest: &Name<'_>,
        now: Instant,
    ) -> Option<Name<'static>> {
        let mut at = Some(name.clone().into_owned());
        while let Some(zone) = at {
            if !zone.is_subdomain_of(closest) {
                return None;
            }
            if self.failing(&zone, now) {
                return Some(zone);
            }
            at = zone.parent().map(Name::into_owned);
        }
        None
    }

    /// Drop the DS evidence held for the zone at `apex`, where it is still `failed`, the evidence
    /// that failed its check. The next chase asks the parent for the DS set, so a forged referral
    /// does not hold the zone Bogus after the attacker is gone
    /// (`07-dnssec-validation/01-chain-of-trust.md`). Newer evidence and the servers stay.
    pub fn forget_signer(&self, apex: &Name<'_>, failed: &Signer) {
        let apex = apex.clone().into_owned();
        self.write(&apex).forget_signer(&apex, failed);
    }

    /// Whether the store holds a zone cut at `name`, live or not.
    ///
    /// A cut the store learned stays a cut when its servers' records die: a zone was delegated
    /// there, and the parent does not speak for the names below it. The reach of a denial
    /// (RFC 8020) stops here.
    pub fn is_cut(&self, name: &Name<'_>) -> bool {
        let name = name.clone().into_owned();
        self.read(&name).zones.contains_key(&name)
    }

    /// Whether every server of the zone at `apex` is known to fail at `now`.
    pub fn failing(&self, apex: &Name<'_>, now: Instant) -> bool {
        let tick = self.tick(now);
        let apex = apex.clone().into_owned();
        self.read(&apex)
            .zones
            .get(&apex)
            .is_some_and(|held| held.failed.load(Ordering::Relaxed) > tick)
    }

    /// The next turn of the choice among the servers of the zone at `apex`.
    ///
    /// A zone the store does not hold shares one counter with every other such zone. The walk
    /// reaches one through a referral it could not store. A turn of zero every time pinned such a
    /// zone to its fastest server, and a slower one that recovered was never asked. Found by
    /// review.
    pub fn turn(&self, apex: &Name<'_>) -> u64 {
        let apex = apex.clone().into_owned();
        let turns = self
            .read(&apex)
            .zones
            .get(&apex)
            .map(|held| held.turns.fetch_add(1, Ordering::Relaxed));
        turns.unwrap_or_else(|| self.unheld_turns.fetch_add(1, Ordering::Relaxed))
    }

    /// Whether the store takes `delegation` on its counts, which the walk asks before it follows a
    /// referral. A referral the store refuses is one the walk refuses as well, because following it
    /// spends what the counts exist to bound.
    pub(crate) fn admits(delegation: &Delegation) -> bool {
        within_counts(delegation)
    }

    /// Remove the cuts `flush` asks for, and say how many went (`06-advanced-cache/04-cache-api.md`).
    ///
    /// A name alone takes the cut at that name. `Below` takes every cut at or below it. Both also
    /// take the closest cut above the name that the store holds, unless that cut is the root's.
    /// That cut is where the walk starts for the name, and a domain that moved to a new provider
    /// has its old servers there. The root's cut goes only with `All` or with a flush of the root,
    /// because losing it makes every walk prime again.
    pub fn flush(&self, flush: &Flush) -> usize {
        let name = match flush {
            Flush::All => {
                return self
                    .shards
                    .iter()
                    .map(|shard| lock_write(shard).clear())
                    .sum();
            }
            Flush::Name(name) | Flush::Below(name) => name,
        };
        let mut flushed = match flush {
            Flush::Below(_) => self
                .shards
                .iter()
                .map(|shard| lock_write(shard).flush_where(|apex| apex.is_subdomain_of(name)))
                .sum(),
            _ => self.write(name).flush_where(|apex| apex == name),
        };
        let mut above = name.parent().map(Name::into_owned);
        while let Some(apex) = above {
            if apex.is_root() {
                break;
            }
            let removed = self.write(&apex).flush_where(|held| *held == apex);
            if removed > 0 {
                flushed += removed;
                break;
            }
            above = apex.parent().map(Name::into_owned);
        }
        flushed
    }

    /// The cut at `name`, where the store holds one, and each cut below it counted into `below`
    /// where the caller passes one (`06-advanced-cache/04-cache-api.md`). It reads the store and
    /// changes nothing, so a browse does not make a zone look used to eviction.
    pub fn survey(
        &self,
        name: &Name<'_>,
        now: Instant,
        below: Option<&mut BelowNames>,
    ) -> (Option<Cut>, CutTotals) {
        let tick = self.tick(now);
        let apex = name.clone().into_owned();
        let cut = self.read(&apex).zones.get(&apex).map(|held| {
            let delegation = &held.delegation;
            let left = delegation
                .servers()
                .expires_at()
                .saturating_duration_since(now)
                .as_secs();
            let servers = delegation
                .server_names()
                .map(|server| CutServer {
                    name: server.clone(),
                    addresses: delegation
                        .addresses()
                        .iter()
                        // Live sets alone: a dead one is glue the walk no longer uses.
                        .filter(|known| known.value().name() == server && known.expires_at() > now)
                        .flat_map(|known| known.value().rdata())
                        .filter_map(|rdata| match rdata {
                            RData::A(address) => Some(IpAddr::V4(*address)),
                            RData::Aaaa(address) => Some(IpAddr::V6(*address)),
                            _ => None,
                        })
                        .collect(),
                })
                .collect();
            Cut {
                ttl: dns_proto::Ttl::new(u32::try_from(left).unwrap_or(u32::MAX))
                    .unwrap_or(dns_proto::Ttl::ZERO),
                failing: held.failed.load(Ordering::Relaxed) > tick,
                servers,
            }
        });
        if let Some(below) = below {
            for shard in &self.shards {
                for apex in lock_read(shard).zones.keys() {
                    below.add(name, apex);
                }
            }
        }
        let totals = CutTotals {
            cuts: self.len(),
            bytes: self.accounted_bytes(),
        };
        (cut, totals)
    }

    /// Give `see` the apex of each cut that the store holds, live or not, for the totals of a browse
    /// that count each name once over several stores.
    pub fn each_cut(&self, mut see: impl FnMut(&Name<'static>)) {
        for shard in &self.shards {
            for apex in lock_read(shard).zones.keys() {
                see(apex);
            }
        }
    }

    /// How many zones the store holds, live or not.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| lock_read(shard).zones.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What the store accounts for, in bytes, over every shard: the entries and the tables that
    /// hold them.
    pub fn accounted_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| lock_read(shard).accounted_bytes())
            .sum()
    }

    /// Milliseconds since this store was built. Saturating, because a moment before the store
    /// existed is as old as anything can be.
    fn tick(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.origin).as_millis()).unwrap_or(u64::MAX)
    }

    fn shard_for(&self, apex: &Name<'_>) -> &RwLock<Shard> {
        // The count is a power of two, so the mask reaches every shard. The cast keeps the low
        // bits, which are the ones the mask reads.
        let index = (self.hasher.hash_one(apex) as usize) & (self.shards.len() - 1);
        &self.shards[index]
    }

    fn read(&self, apex: &Name<'_>) -> RwLockReadGuard<'_, Shard> {
        lock_read(self.shard_for(apex))
    }

    fn write(&self, apex: &Name<'_>) -> RwLockWriteGuard<'_, Shard> {
        lock_write(self.shard_for(apex))
    }
}

impl Default for Delegations {
    fn default() -> Self {
        Self::new(Self::DEFAULT_BYTES)
    }
}

/// A read lock that survives a writer that panicked. The data is plain values, and a panic in the
/// middle of an insert leaves a shard that is still a set of valid delegations.
fn lock_read(shard: &RwLock<Shard>) -> RwLockReadGuard<'_, Shard> {
    match shard.read() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A write lock that survives a writer that panicked, for the reason [`lock_read`] gives.
fn lock_write(shard: &RwLock<Shard>) -> RwLockWriteGuard<'_, Shard> {
    match shard.write() {
        Ok(shard) => shard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Whether a delegation stays inside the two counts of [`Delegations`].
fn within_counts(delegation: &Delegation) -> bool {
    delegation.server_names().count() <= Delegations::MAX_SERVERS
        && delegation
            .server_names()
            .all(|server| delegation.addresses_of(server) <= Delegations::MAX_ADDRESSES)
}

/// Whether a server of `told_by` holds the authority each set of this delegation claims.
///
/// The NS set by its rank. A referral is the parent speaking, so the apex is strictly below the
/// zone that sent it. The `Zone` and `Answer` ranks are the zone speaking about itself, so the
/// apex is the zone that sent it. An NS set is never additional data.
///
/// Every address is at or below the zone that sent it, whatever its rank. That is the bailiwick
/// rule the reader holds for glue, and it holds for an answer as well: an address for a server
/// outside that zone is data about another zone's name, and the zone that sent this reply does not
/// hold it. Such an address is an answer from that other zone, so it belongs in the answer cache,
/// where it is read as one. The first version let an answer-ranked address through for any name,
/// which let `example.com` plant an address for a server of `provider.test`. Found by review. For
/// a referral the sender is the parent, so sibling glue passes. The version after that held every
/// address under the child apex, and a live run found `com` unreachable without it.
fn told_by_its_zone(delegation: &Delegation, told_by: &Name<'_>) -> bool {
    let apex = delegation.apex();
    let servers = match delegation.servers().source() {
        Source::Parent => apex != told_by && apex.is_subdomain_of(told_by),
        Source::Zone | Source::Answer => apex == told_by,
        Source::Additional => false,
    };
    let addresses = delegation
        .addresses()
        .iter()
        .all(|known| known.value().name().is_subdomain_of(told_by));
    servers && addresses
}

/// One slice of the store, with its own lock and its own share of the budget.
///
/// `sample` holds the same keys as `zones`, so eviction can reach an entry without walking the
/// map. The keys are shared rather than copied, and each entry records where its key sits so that
/// removing one costs nothing. The two agree at all times, which is the rule the answer cache
/// learned when a list that named entries the map no longer held grew without bound.
#[derive(Debug)]
struct Shard {
    zones: HashMap<Arc<Name<'static>>, Held>,
    sample: Vec<Arc<Name<'static>>>,
    /// What the entries account for. The tables are measured on demand and added in
    /// [`Shard::accounted_bytes`].
    bytes: usize,
    budget: usize,
}

#[derive(Debug)]
struct Held {
    delegation: Delegation,
    slot: usize,
    /// What this entry accounts for, so replacing it gives back the right number.
    bytes: usize,
    /// When the walk last used it, in milliseconds since the store was built. Atomic, because a
    /// lookup holds the read lock.
    used: AtomicU64,
    /// How many times the walk used it, saturating. What eviction reads first.
    uses: AtomicU32,
    /// Until when every server of the zone is known to fail, in the same milliseconds as `used`.
    /// Zero where nothing failed. Atomic, because the walk records a failure without the write
    /// lock.
    failed: AtomicU64,
    /// How many times the walk chose among this zone's servers, wrapping. It decides which turns
    /// explore a slower server (`05-ns-selection.md`). One counter per zone rather than one for
    /// the store, so one busy zone cannot spend the explore turns of a quiet one.
    turns: AtomicU64,
    /// How many times in a row the zone failed with no useful reply between, which lengthens
    /// each mark (RFC 9520 section 3.2).
    repeats: AtomicU32,
}

impl Shard {
    fn new(budget: usize) -> Self {
        Self {
            zones: HashMap::new(),
            sample: Vec::new(),
            bytes: 0,
            budget,
        }
    }

    /// The entries and the tables that hold them. The spare capacity of the map and of the sample
    /// list is memory this shard owns, and counting only what the entries hold let a shard meet
    /// its budget while it held more. Found by review.
    fn accounted_bytes(&self) -> usize {
        self.bytes
            + self.zones.capacity() * size_of::<(Arc<Name<'static>>, Held)>()
            + self.sample.capacity() * size_of::<Arc<Name<'static>>>()
    }

    fn usable(&self, apex: &Name<'static>, now: Instant, tick: u64) -> Option<Delegation> {
        let held = self.zones.get(apex)?;
        let live = held.delegation.live(now)?;
        held.used.store(tick, Ordering::Relaxed);
        // Saturating rather than wrapping. A count that wrapped to zero would make the busiest
        // zone in the store the first one evicted. Two lookups racing lose one increment, and the
        // count is a rank rather than a total.
        let uses = held.uses.load(Ordering::Relaxed);
        held.uses.store(uses.saturating_add(1), Ordering::Relaxed);
        Some(live)
    }

    fn put(&mut self, delegation: Delegation, now: Instant, tick: u64) -> bool {
        let apex = delegation.apex().clone();
        let merged = match self.zones.get(&apex) {
            Some(held) => {
                let mut merged = held.delegation.clone();
                merged.absorb(delegation, now);
                merged
            }
            None => delegation,
        };
        // What nobody can use is not stored. A set that arrived dead by the clock is for the one
        // resolution that read it, which is what a time to live of zero means (RFC 1035 section
        // 3.2.1), and `absorb` leaves such a set out. Tested on the merge rather than on what
        // arrived: a zone's own NS set usually carries no glue, and the glue the store already
        // holds is what makes it usable. The first version tested what arrived and refused that
        // upgrade. Found by review.
        let Some(mut merged) = merged.live(now) else {
            return false;
        };
        // Tested again after the merge. Two referrals inside the counts can merge into a delegation
        // past them, where the second names addresses the first did not.
        let mut bytes = merged.heap_size() + apex.wire_len();
        // Evidence too large for a share is left out rather than the delegation refused whole. The
        // chase asks for the DS set then, and the walk still has the servers.
        if bytes > self.budget / LARGEST_SHARE && merged.signer() != &Signer::Unknown {
            merged = merged.without_signer();
            bytes = merged.heap_size() + apex.wire_len();
        }
        if !within_counts(&merged) || bytes > self.budget / LARGEST_SHARE {
            return false;
        }

        match self.zones.get_mut(&apex) {
            Some(held) => {
                // A delegation that could not be used any more is being replaced by a new one, so
                // the uses it earned belong to what died. Keeping them let a zone refreshed now and
                // then hold a busy zone's place forever. Found by review.
                if held.delegation.live(now).is_none() {
                    held.uses.store(0, Ordering::Relaxed);
                }
                // A failure belongs to the servers that failed. A new NS set names servers nobody
                // has asked, so the mark goes. The same set arriving again, after the old copy
                // died, keeps it: those are the servers that were silent a moment ago. Found by
                // review.
                if !same_servers(held.delegation.servers().value(), merged.servers().value()) {
                    held.failed.store(0, Ordering::Relaxed);
                    held.repeats.store(0, Ordering::Relaxed);
                }
                self.bytes = self.bytes - held.bytes + bytes;
                held.delegation = merged;
                held.bytes = bytes;
                held.used.store(tick, Ordering::Relaxed);
            }
            None => {
                let key = Arc::new(apex.clone());
                let slot = self.sample.len();
                self.sample.push(Arc::clone(&key));
                self.zones.insert(
                    key,
                    Held {
                        delegation: merged,
                        slot,
                        bytes,
                        used: AtomicU64::new(tick),
                        uses: AtomicU32::new(0),
                        failed: AtomicU64::new(0),
                        turns: AtomicU64::new(0),
                        repeats: AtomicU32::new(0),
                    },
                );
                self.bytes += bytes;
            }
        }
        self.evict_to_budget(&apex, now, tick);
        self.zones.contains_key(&apex)
    }

    fn forget_signer(&mut self, apex: &Name<'static>, failed: &Signer) {
        let Some(held) = self.zones.get_mut(apex) else {
            return;
        };
        if held.delegation.signer() != failed {
            return;
        }
        held.delegation = held.delegation.clone().without_signer();
        let bytes = held.delegation.heap_size() + apex.wire_len();
        self.bytes = self.bytes - held.bytes + bytes;
        held.bytes = bytes;
    }

    /// Merge one address set into the delegation held for `apex`, under the same bounds as a whole
    /// delegation. Nothing is evicted for it, because it improves a zone the shard already holds.
    fn put_address(
        &mut self,
        apex: &Name<'static>,
        address: Known<RecordSet>,
        now: Instant,
    ) -> bool {
        // The whole of what the shard accounts for, tables included, because that is what the
        // budget bounds. Found by review.
        let accounted = self.accounted_bytes();
        let Some(held) = self.zones.get_mut(apex) else {
            return false;
        };
        if !held.delegation.names(address.value().name()) {
            return false;
        }
        // Merged into what is live, so a dead set counts against neither the counts nor the
        // budget. Found by review.
        let Some(mut merged) = held.delegation.live(now) else {
            return false;
        };
        merged.take_address(address, now);
        let bytes = merged.heap_size() + apex.wire_len();
        if !within_counts(&merged) || bytes > self.budget / LARGEST_SHARE {
            return false;
        }
        if accounted - held.bytes + bytes > self.budget {
            return false;
        }
        self.bytes = self.bytes - held.bytes + bytes;
        held.delegation = merged;
        held.bytes = bytes;
        true
    }

    /// Drop zones until the shard fits its budget, never the one just stored.
    ///
    /// The zone just stored is the one the walk is about to ask, so evicting it for its own
    /// arrival spends the referral that taught it. It has no uses yet, which makes it the first
    /// choice of a full shard under ordinary load. Found by review.
    fn evict_to_budget(&mut self, keep: &Name<'static>, now: Instant, tick: u64) {
        while self.accounted_bytes() > self.budget {
            // A map does not give its buckets back when entries leave, so a shard that shrank far
            // below what it once held is over its budget in empty buckets. Evicting more entries
            // cannot fix that, and it empties the shard. Found by review.
            if self.zones.capacity() > 4 * self.zones.len().max(8) {
                self.zones.shrink_to_fit();
                self.sample.shrink_to_fit();
                continue;
            }
            let Some(victim) = self.coldest(keep, now, tick) else {
                self.zones.shrink_to_fit();
                self.sample.shrink_to_fit();
                return;
            };
            self.remove(&victim);
        }
    }

    /// The least valuable of a sample of zones.
    ///
    /// A delegation nobody can use goes first. Then the one used least often, then the deepest,
    /// then the least recently used. A flood looks like this here: a hostile zone answers every
    /// name a client asks about with a referral to a new zone below it, and each of those zones is
    /// used once. The zones a network relies on are used by every walk that goes through them, so
    /// the count of uses is what tells them apart. Recency alone hands them to the flood, which is
    /// what the answer cache's own flood test showed.
    ///
    /// Depth comes after the count rather than before it. The first version put depth first, and
    /// review was right that a flood at depth two then ties with `example.com` and wins on
    /// recency. Depth is still the right tie-break between two zones used as often: a flood cannot
    /// make its zones shallow, and the walk needs the top of the tree before it needs anything
    /// below it.
    fn coldest(&self, keep: &Name<'static>, now: Instant, tick: u64) -> Option<Arc<Name<'static>>> {
        if self.sample.is_empty() {
            return None;
        }
        let mut worst: Option<(Worth, &Arc<Name<'static>>)> = None;
        for draw in 0..SAMPLE {
            let key = &self.sample[self.draw(tick, draw) % self.sample.len()];
            if **key == *keep {
                continue;
            }
            let Some(held) = self.zones.get(key) else {
                continue; // Cannot happen: the two are kept in step.
            };
            // A dead delegation that carries a live failure mark counts as live. The mark is what
            // keeps the walk from the zone's parent (RFC 9520 section 3.3), and evicting it first
            // sent the next query there. Found by review. A flood cannot make many of these,
            // because each one costs a timeout on every server of its zone.
            let value = (
                held.delegation.live(now).is_some() || held.failed.load(Ordering::Relaxed) > tick,
                held.uses.load(Ordering::Relaxed),
                std::cmp::Reverse(key.label_count()),
                held.used.load(Ordering::Relaxed),
            );
            if worst.as_ref().is_none_or(|(seen, _)| value < *seen) {
                worst = Some((value, key));
            }
        }
        // Eight draws can all land on the zone being kept where the shard holds only a few. Any
        // other zone is then the choice, because a shard over its budget with something to drop
        // must drop it.
        worst
            .map(|(_, key)| key)
            .or_else(|| self.sample.iter().find(|key| ***key != *keep))
            .map(Arc::clone)
    }

    /// A number to index the sample list with. Not from a random generator, for the reason the
    /// answer cache gives: the list is private and its order comes from insertion, so nothing
    /// outside can steer where a draw lands.
    fn draw(&self, tick: u64, draw: usize) -> usize {
        let mut state = tick
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(draw as u64)
            .wrapping_add(self.zones.len() as u64);
        state ^= state >> 33;
        state = state.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        state ^= state >> 29;
        state as usize
    }

    /// Remove every zone `doomed` picks, through [`Shard::remove`], and say how many went.
    fn flush_where(&mut self, doomed: impl Fn(&Name<'static>) -> bool) -> usize {
        let keys: Vec<Arc<Name<'static>>> = self
            .zones
            .keys()
            .filter(|apex| doomed(apex))
            .map(Arc::clone)
            .collect();
        for key in &keys {
            self.remove(key);
        }
        keys.len()
    }

    /// Remove every zone and give the tables back, and say how many went.
    fn clear(&mut self) -> usize {
        let count = self.zones.len();
        self.zones = HashMap::new();
        self.sample = Vec::new();
        self.bytes = 0;
        count
    }

    /// Drop a zone and give its bytes back.
    fn remove(&mut self, key: &Arc<Name<'static>>) {
        let Some(held) = self.zones.remove(key) else {
            return;
        };
        self.bytes -= held.bytes;
        self.sample.swap_remove(held.slot);
        // The last key moved into the hole, so the entry it names learns its new place.
        if let Some(moved) = self.sample.get(held.slot)
            && let Some(entry) = self.zones.get_mut(moved)
        {
            entry.slot = held.slot;
        }
    }
}

/// What eviction compares, lowest first: usable, then used more often, then shallower, then more
/// recently used.
type Worth = (bool, u32, std::cmp::Reverse<usize>, u64);

/// Whether two NS sets name the same servers, in any order. A set is a set, and a referral
/// that lists the same servers in another order is the same delegation. Comparing the lists in
/// order cleared a failure mark on a reordered copy. Found by review.
fn same_servers(one: &RecordSet, other: &RecordSet) -> bool {
    let (one, other) = (one.rdata(), other.rdata());
    one.len() == other.len()
        && one.iter().all(|rdata| other.contains(rdata))
        && other.iter().all(|rdata| one.contains(rdata))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::delegation::{Known, Source};
    use dns_proto::{Class, RData, Record, Ttl};
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use tadoru_core::RecordSet;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// An NS set for `apex` naming `servers`, from `source`, that dies `life` after `now`.
    fn servers(
        apex: &str,
        names: &[&str],
        source: Source,
        now: Instant,
        life: Duration,
    ) -> Known<RecordSet> {
        let ttl = Ttl::new(300).unwrap();
        let records = names
            .iter()
            .map(|server| Record::new(name(apex), Class::IN, ttl, RData::Ns(name(server))))
            .collect();
        Known::new(RecordSet::new(records).unwrap(), now + life, source)
    }

    /// `count` addresses for `server`, from `source`, that die `life` after `now`.
    fn addresses(
        server: &str,
        count: u8,
        source: Source,
        now: Instant,
        life: Duration,
    ) -> Known<RecordSet> {
        let ttl = Ttl::new(300).unwrap();
        let records = (0..count)
            .map(|last| {
                let address = RData::A(Ipv4Addr::new(192, 0, 2, last));
                Record::new(name(server), Class::IN, ttl, address)
            })
            .collect();
        Known::new(RecordSet::new(records).unwrap(), now + life, source)
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// A delegation of `apex` to one server inside it, with its glue, alive for an hour.
    fn inside(apex: &str, now: Instant) -> Delegation {
        // The root has no parent to refer to it, so its NS set is the one it gave about itself,
        // which is what priming stores.
        let (server, source) = match apex {
            "." => ("ns1".to_string(), Source::Zone),
            _ => (format!("ns1.{apex}"), Source::Parent),
        };
        Delegation::new(
            name(apex),
            servers(apex, &[&server], source, now, HOUR),
            vec![addresses(&server, 1, Source::Additional, now, HOUR)],
        )
        .expect("one delegation")
    }

    /// Store a delegation as the zone its rank says sent it: the parent for a referral, and the
    /// zone itself otherwise.
    fn put(store: &Delegations, delegation: Delegation, now: Instant) -> bool {
        let told_by = match delegation.servers().source() {
            Source::Parent => delegation.apex().parent().map(Name::into_owned),
            _ => Some(delegation.apex().clone()),
        }
        .expect("the root is never a referral");
        store.insert(delegation, &told_by, now)
    }

    /// What one entry accounts for, less its slot in the tables.
    fn cost(delegation: &Delegation) -> usize {
        delegation.heap_size() + delegation.apex().wire_len()
    }

    fn store() -> Delegations {
        Delegations::with_shards(1, Delegations::DEFAULT_BYTES)
    }

    fn apex_of(found: Option<Delegation>) -> Option<String> {
        found.map(|delegation| delegation.apex().to_string())
    }

    // Finding the closest zone.

    #[test]
    fn the_deepest_known_zone_answers() {
        let now = Instant::now();
        let store = store();
        for apex in [".", "com", "example.com"] {
            assert!(put(&store, inside(apex, now), now), "{apex}");
        }

        let found = store.closest(&name("www.example.com"), RecordType::A, now);

        assert_eq!(apex_of(found).as_deref(), Some("example.com."));
    }

    #[test]
    fn a_name_below_an_unknown_zone_gets_its_closest_ancestor() {
        let now = Instant::now();
        let store = store();
        put(&store, inside(".", now), now);
        put(&store, inside("com", now), now);

        let found = store.closest(&name("www.example.com"), RecordType::A, now);

        assert_eq!(apex_of(found).as_deref(), Some("com."));
    }

    #[test]
    fn an_empty_store_knows_no_zone() {
        let store = store();

        assert_eq!(
            store.closest(&name("example.com"), RecordType::A, Instant::now()),
            None
        );
        assert!(store.is_empty());
    }

    /// A DS record lives in the parent zone (RFC 4035 section 3.1.4.1), so the question goes to the
    /// servers of `com` even where the servers of `example.com` are known.
    #[test]
    fn a_ds_question_starts_at_the_parent() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("com", now), now);
        put(&store, inside("example.com", now), now);

        let ds = store.closest(&name("example.com"), RecordType::DS, now);
        let a = store.closest(&name("example.com"), RecordType::A, now);

        assert_eq!(apex_of(ds).as_deref(), Some("com."));
        assert_eq!(apex_of(a).as_deref(), Some("example.com."));
    }

    #[test]
    fn a_ds_question_for_the_root_starts_at_the_root() {
        let now = Instant::now();
        let store = store();
        put(&store, inside(".", now), now);

        let found = store.closest(&Name::root(), RecordType::DS, now);

        assert_eq!(apex_of(found).as_deref(), Some("."));
    }

    // What a usable delegation is.

    #[test]
    fn a_dead_ns_set_sends_the_walk_to_the_parent() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("com", now), now);
        put(&store, inside("example.com", now), now);

        let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);

        assert_eq!(found, None, "every delegation here died after an hour");

        let mut long = inside("com", now);
        long.absorb(
            Delegation::new(
                name("com"),
                servers("com", &["ns1.com"], Source::Parent, now, 3 * HOUR),
                vec![addresses("ns1.com", 1, Source::Additional, now, 3 * HOUR)],
            )
            .unwrap(),
            now,
        );
        put(&store, long, now);
        let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);
        assert_eq!(apex_of(found).as_deref(), Some("com."));
    }

    #[test]
    fn a_dead_address_set_is_left_out() {
        let now = Instant::now();
        let store = store();
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com", "ns2.example.com"],
                Source::Parent,
                now,
                3 * HOUR,
            ),
            vec![
                addresses("ns1.example.com", 1, Source::Additional, now, HOUR),
                addresses("ns2.example.com", 1, Source::Additional, now, 3 * HOUR),
            ],
        )
        .unwrap();
        put(&store, delegation, now);

        let found = store
            .closest(&name("example.com"), RecordType::A, now + 2 * HOUR)
            .expect("the second address is alive");

        let left: Vec<String> = found
            .addresses()
            .iter()
            .map(|known| known.value().name().to_string())
            .collect();
        assert_eq!(left, ["ns2.example.com."]);
    }

    /// A server inside the zone can only get its address from the zone, and reaching the zone
    /// needs an address. So a delegation whose every such address died is passed over for the
    /// parent, which answers with a fresh referral.
    #[test]
    fn a_zone_whose_every_address_died_is_passed_over() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("com", now), now);
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com"],
                Source::Parent,
                now,
                3 * HOUR,
            ),
            vec![addresses(
                "ns1.example.com",
                1,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();
        put(&store, delegation, now);
        let mut com = inside("com", now);
        com.absorb(
            Delegation::new(
                name("com"),
                servers("com", &["ns1.com"], Source::Parent, now, 3 * HOUR),
                vec![addresses("ns1.com", 1, Source::Additional, now, 3 * HOUR)],
            )
            .unwrap(),
            now,
        );
        put(&store, com, now);

        let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);

        assert_eq!(apex_of(found).as_deref(), Some("com."));
    }

    /// A server named outside the zone is resolved by name, so a delegation naming one is usable
    /// with no address at all.
    #[test]
    fn a_zone_with_a_server_outside_it_is_used_without_an_address() {
        let now = Instant::now();
        let store = store();
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns.provider.test"],
                Source::Parent,
                now,
                HOUR,
            ),
            Vec::new(),
        )
        .unwrap();
        put(&store, delegation, now);

        let found = store.closest(&name("www.example.com"), RecordType::A, now);

        assert_eq!(apex_of(found).as_deref(), Some("example.com."));
    }

    // The ranks.

    /// A referral from the parent cannot overwrite the NS set the zone gave about itself, and glue
    /// cannot overwrite an address a zone answered with (RFC 2181 section 5.4.1).
    #[test]
    fn a_lower_rank_never_replaces_a_higher_one() {
        let now = Instant::now();
        let store = store();
        let own = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            vec![addresses("ns1.example.com", 1, Source::Answer, now, HOUR)],
        )
        .unwrap();
        put(&store, own, now);
        let referral = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com", "ns.attacker.test"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns1.example.com",
                3,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();
        put(&store, referral, now);

        let found = store
            .closest(&name("example.com"), RecordType::A, now)
            .unwrap();

        assert_eq!(found.servers().source(), Source::Zone);
        assert_eq!(found.server_names().count(), 1);
        assert_eq!(found.addresses()[0].source(), Source::Answer);
        assert_eq!(found.addresses()[0].value().count(), 1);
    }

    /// A set of the same rank is the newer copy of the same thing, and it replaces the old one.
    #[test]
    fn the_same_rank_replaces_what_is_held() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        let newer = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns2.example.com"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns2.example.com",
                1,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();
        put(&store, newer, now);

        let found = store
            .closest(&name("example.com"), RecordType::A, now)
            .unwrap();

        let names: Vec<String> = found.server_names().map(ToString::to_string).collect();
        assert_eq!(names, ["ns2.example.com."]);
        assert_eq!(
            found.addresses().len(),
            1,
            "the address of a server the new set no longer names stayed"
        );
    }

    /// A dead set of a high rank is still dead, so a referral replaces it.
    #[test]
    fn a_dead_higher_rank_is_replaced() {
        let now = Instant::now();
        let store = store();
        let own = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            vec![addresses("ns1.example.com", 1, Source::Answer, now, HOUR)],
        )
        .unwrap();
        put(&store, own, now);
        let later = now + 2 * HOUR;
        put(&store, inside("example.com", later), later);

        let found = store
            .closest(&name("example.com"), RecordType::A, later)
            .unwrap();

        assert_eq!(found.servers().source(), Source::Parent);
    }

    // The bounds.

    /// A referral naming two hundred servers is refused whole rather than cut, because which to
    /// keep would be the order the sender chose.
    #[test]
    fn a_delegation_naming_too_many_servers_is_refused() {
        let now = Instant::now();
        let store = store();
        let many: Vec<String> = (0..200).map(|n| format!("ns{n}.provider.test")).collect();
        let names: Vec<&str> = many.iter().map(String::as_str).collect();
        let delegation = Delegation::new(
            name("example.com"),
            servers("example.com", &names, Source::Parent, now, HOUR),
            Vec::new(),
        )
        .unwrap();

        assert!(!put(&store, delegation, now));
        assert!(store.is_empty());
    }

    #[test]
    fn a_server_carrying_too_many_addresses_is_refused() {
        let now = Instant::now();
        let store = store();
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns1.example.com",
                17,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();

        assert!(!put(&store, delegation, now));
    }

    /// The counts are tested after the merge as well. Two referrals inside them can merge into one
    /// past them.
    #[test]
    fn a_merge_past_the_counts_is_refused() {
        let now = Instant::now();
        let store = store();
        let first = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            vec![addresses("ns1.example.com", 10, Source::Answer, now, HOUR)],
        )
        .unwrap();
        assert!(put(&store, first, now));
        // An AAAA set beside the A set, of the same rank as the first delegation's NS set.
        let ttl = Ttl::new(300).unwrap();
        let v6: Vec<Record<'static>> = (0..10u16)
            .map(|last| {
                let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
                Record::new(
                    name("ns1.example.com"),
                    Class::IN,
                    ttl,
                    RData::Aaaa(address),
                )
            })
            .collect();
        let six = Known::new(RecordSet::new(v6).unwrap(), now + HOUR, Source::Additional);
        let second = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            vec![six],
        )
        .unwrap();

        assert!(
            !put(&store, second, now),
            "20 addresses for one server were stored"
        );
        let found = store
            .closest(&name("example.com"), RecordType::A, now)
            .unwrap();
        assert_eq!(found.addresses_of(&name("ns1.example.com")), 10);
    }

    /// The largest delegation the counts allow fits the share of the smallest shard, so the byte
    /// bound never refuses a delegation the counts accept.
    #[test]
    fn the_largest_delegation_fits_the_smallest_shard() {
        let now = Instant::now();
        // Names of 255 octets, the longest the DNS holds, so each server costs the most. They sit
        // inside the apex, because every address in a delegation does.
        let label = "a".repeat(63);
        let long = |n: usize| {
            format!(
                "{n:02}{}.{label}.{label}.{}.test",
                &label[2..],
                &label[..56]
            )
        };
        let names: Vec<String> = (0..Delegations::MAX_SERVERS).map(long).collect();
        assert!(names.iter().all(|server| name(server).wire_len() == 255));
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let ttl = Ttl::new(300).unwrap();
        let mut sets = Vec::new();
        for server in &names {
            let v4 = (0..8u8)
                .map(|last| {
                    let address = RData::A(Ipv4Addr::new(192, 0, 2, last));
                    Record::new(name(server), Class::IN, ttl, address)
                })
                .collect();
            let v6 = (0..8u16)
                .map(|last| {
                    let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
                    Record::new(name(server), Class::IN, ttl, RData::Aaaa(address))
                })
                .collect();
            for set in [v4, v6] {
                sets.push(Known::new(
                    RecordSet::new(set).unwrap(),
                    now + HOUR,
                    Source::Additional,
                ));
            }
        }
        let largest = Delegation::new(
            name("test"),
            servers("test", &refs, Source::Parent, now, HOUR),
            sets,
        )
        .unwrap();

        assert!(within_counts(&largest));
        assert!(
            cost(&largest) <= Delegations::MIN_SHARD_BYTES / LARGEST_SHARE,
            "the largest delegation costs {} bytes",
            cost(&largest)
        );
        let store = Delegations::with_shards(1, 0);
        assert!(put(&store, largest, now), "the smallest shard refused it");
    }

    /// Evidence too large for its share of a shard is left out, and the delegation is still stored,
    /// so the walk keeps its servers and the chase asks for the DS set.
    #[test]
    fn evidence_too_large_is_left_out_rather_than_the_delegation() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        let huge: Vec<RecordSet> = (0u8..10)
            .map(|n| {
                let bitmap = dns_proto::TypeBitmap::from_types(
                    &(0..=255u16)
                        .map(|w| RecordType::new(w * 256 + 255))
                        .collect::<Vec<_>>(),
                );
                let nsec3 = dns_proto::Nsec3::new(
                    dns_proto::Nsec3Hash::SHA1,
                    0,
                    0,
                    vec![],
                    vec![n; 20],
                    bitmap,
                )
                .unwrap();
                RecordSet::new(vec![Record::new(
                    name(&format!("h{n}.test")),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Nsec3(nsec3),
                )])
                .unwrap()
            })
            .collect();
        let evidence = tadoru_core::Evidence::new(huge, vec![]).unwrap();
        assert!(
            evidence.heap_size() > Delegations::MIN_SHARD_BYTES / LARGEST_SHARE,
            "the test needs evidence past a share"
        );
        let signer = crate::delegation::Signer::Unsigned {
            evidence: Known::new(evidence, now + HOUR, Source::Parent),
        };
        let delegation = inside("example.test", now).with_signer(signer).unwrap();
        assert!(put(&store, delegation, now), "the servers are stored");
        let held = store
            .closest(&name("www.example.test"), RecordType::A, now)
            .unwrap();
        assert_eq!(held.signer(), &crate::delegation::Signer::Unknown);
    }

    /// A namespace built to fill the store does not take it past its budget.
    #[test]
    fn the_byte_budget_holds_under_a_flood() {
        let now = Instant::now();
        let store = Delegations::with_shards(2, 0);
        for n in 0..20_000 {
            put(&store, inside(&format!("z{n}.attacker.test"), now), now);
        }

        assert!(store.accounted_bytes() <= 2 * Delegations::MIN_SHARD_BYTES);
        assert!(store.len() > 100, "the store held almost nothing");
        assert!(
            store.len() < 20_000,
            "nothing was evicted, so the test proves nothing"
        );
    }

    /// A flood of deep zones does not take the top of the tree. Each walk that starts above the
    /// flood uses the root and `com`, and a depth-blind recency rule would still hand them to it.
    #[test]
    fn the_top_of_the_tree_survives_a_flood_of_deep_zones() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        put(&store, inside(".", now), now);
        put(&store, inside("com", now), now);
        for n in 0..20_000u64 {
            let at = now + Duration::from_millis(n);
            put(&store, inside(&format!("z{n}.attacker.test"), at), at);
        }

        let found = store.closest(&name("www.example.com"), RecordType::A, now);

        assert_eq!(apex_of(found).as_deref(), Some("com."));
        let root = store.closest(&name("example.org"), RecordType::A, now);
        assert_eq!(apex_of(root).as_deref(), Some("."));
    }

    /// The map and the sample list stay in step through removals, which is where a list naming
    /// entries the map no longer holds would grow.
    #[test]
    fn the_sample_list_and_the_map_stay_in_step() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        for n in 0..5_000 {
            put(&store, inside(&format!("z{n}.attacker.test"), now), now);
        }

        let shard = lock_read(&store.shards[0]);
        assert_eq!(shard.sample.len(), shard.zones.len());
        for (index, key) in shard.sample.iter().enumerate() {
            assert_eq!(shard.zones[key].slot, index, "{key}");
        }
        let total: usize = shard.zones.values().map(|held| held.bytes).sum();
        assert_eq!(total, shard.bytes, "the accounting drifted");
    }

    /// A referral is the parent speaking, so a server can refer only to a zone below its own. A
    /// zone's own NS set comes from that zone. A caller that passes one zone's reply as another's is
    /// refused at this boundary as well as in the reader. Found by review.
    #[test]
    fn a_set_is_refused_from_a_zone_without_the_authority_it_claims() {
        let now = Instant::now();
        let store = store();

        let sideways = inside("example.com", now);
        assert!(
            !store.insert(sideways, &name("bank.test"), now),
            "a referral from a sibling"
        );

        let upward = inside("example.com", now);
        assert!(
            !store.insert(upward, &name("www.example.com"), now),
            "a referral from below the apex"
        );

        let own = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            Vec::new(),
        )
        .unwrap();
        assert!(
            !store.insert(own, &name("com"), now),
            "the parent claimed the zone's own rank"
        );

        assert!(store.is_empty());
    }

    /// Glue is at or below the apex. An address from the additional section for a server outside
    /// the zone is another zone's data, whoever passes it in.
    #[test]
    fn glue_outside_the_apex_is_refused() {
        let now = Instant::now();
        let store = store();
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns.provider.test"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns.provider.test",
                1,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();

        assert!(!put(&store, delegation, now));
    }

    /// Sibling glue from the parent is kept: `ns.provider.com` is outside `example.com` and inside
    /// `com`, which sent the referral.
    #[test]
    fn sibling_glue_from_the_parent_is_kept() {
        let now = Instant::now();
        let store = store();
        let delegation = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns.provider.com"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns.provider.com",
                1,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();

        assert!(put(&store, delegation, now));
    }

    /// A flood at depth two ties with `example.com` on depth, so depth alone hands it over. The
    /// count of uses keeps it: the walk used it, and each zone of the flood was used by nobody.
    /// Found by review.
    #[test]
    fn a_zone_in_use_survives_a_flood_at_its_own_depth() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        put(&store, inside("example.com", now), now);
        for _ in 0..3 {
            store.closest(&name("www.example.com"), RecordType::A, now);
        }
        for n in 0..20_000u64 {
            let at = now + Duration::from_millis(n);
            put(&store, inside(&format!("z{n}.test"), at), at);
        }

        let found = store.closest(&name("www.example.com"), RecordType::A, now);

        assert_eq!(apex_of(found).as_deref(), Some("example.com."));
    }

    /// Every shard gets at least the smallest share, so a small budget over many shards used to
    /// spend a multiple of itself. The shard count now falls to what the budget can give. Found by
    /// review.
    #[test]
    fn a_small_budget_is_not_multiplied_by_the_shard_count() {
        let store = Delegations::with_shards(32, Delegations::DEFAULT_BYTES);
        assert_eq!(store.shards.len(), 16);

        let tiny = Delegations::with_shards(32, 1);
        assert_eq!(tiny.shards.len(), 1);
    }

    /// An address is at or below the apex, whatever its rank. An answer-ranked address for a server
    /// outside the zone is data about another zone's name. Found by review.
    #[test]
    fn an_address_outside_the_apex_is_refused_whatever_its_rank() {
        let now = Instant::now();
        let store = store();
        let planted = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns.provider.test"],
                Source::Zone,
                now,
                HOUR,
            ),
            vec![addresses("ns.provider.test", 1, Source::Answer, now, HOUR)],
        )
        .unwrap();

        assert!(!put(&store, planted, now));
    }

    /// A zone just stored is the one the walk is about to ask. It has no uses yet, which makes it
    /// the first choice of a full shard, so the insert that stores it never evicts it. Found by
    /// review.
    #[test]
    fn a_zone_survives_the_insert_that_stores_it() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        for n in 0..5_000 {
            put(&store, inside(&format!("z{n}.test"), now), now);
            // Each zone is used once, the way the walk uses what it learns, so a newcomer with no
            // uses is the least used zone in the shard.
            store.closest(&name(&format!("www.z{n}.test")), RecordType::A, now);
        }

        for n in 0..200 {
            let apex = format!("new{n}.test");
            assert!(put(&store, inside(&apex, now), now), "{apex}");
            let found = store.closest(&name(&apex), RecordType::A, now);
            assert_eq!(apex_of(found), Some(format!("{apex}.")));
        }
    }

    /// The uses a zone earned belong to the delegation that earned them. A dead delegation replaced
    /// by a new one starts again, or a zone refreshed now and then holds a busy zone's place forever.
    /// Found by review.
    #[test]
    fn a_dead_zone_replaced_starts_its_count_again() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        for _ in 0..10 {
            store.closest(&name("example.com"), RecordType::A, now);
        }
        let uses = |store: &Delegations| {
            lock_read(&store.shards[0]).zones[&name("example.com")]
                .uses
                .load(Ordering::Relaxed)
        };
        assert_eq!(uses(&store), 10);

        let later = now + 2 * HOUR;
        put(&store, inside("example.com", later), later);

        assert_eq!(uses(&store), 0);
    }

    /// A shard that once held many zones and now holds few is over its budget in empty buckets.
    /// Eviction gives them back rather than emptying the shard. Found by review.
    #[test]
    fn empty_buckets_are_given_back_rather_than_zones() {
        let now = Instant::now();
        let store = Delegations::with_shards(1, 0);
        for n in 0..1_000 {
            put(&store, inside(&format!("z{n}.test"), now), now);
        }
        {
            let mut shard = match store.shards[0].write() {
                Ok(shard) => shard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let keys: Vec<Arc<Name<'static>>> = shard.sample.iter().skip(2).cloned().collect();
            for key in &keys {
                shard.remove(key);
            }
            // A budget the two zones fit and the grown table does not.
            shard.budget = shard.bytes + 64 * size_of::<(Arc<Name<'static>>, Held)>();
        }

        put(&store, inside("fresh.test", now), now);

        assert_eq!(
            store.len(),
            3,
            "eviction emptied the shard to pay for empty buckets"
        );
    }

    /// A zone's own NS set usually arrives with no glue. The glue the store holds is what makes it
    /// usable, so the test runs on the merge and the upgrade is stored. Found by review.
    #[test]
    fn a_zones_own_set_with_no_glue_upgrades_what_the_store_holds() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        let own = Delegation::new(
            name("example.com"),
            servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
            Vec::new(),
        )
        .unwrap();

        assert!(put(&store, own, now));

        let held = store
            .closest(&name("www.example.com"), RecordType::A, now)
            .unwrap();
        assert_eq!(held.servers().source(), Source::Zone);
        assert_eq!(held.addresses().len(), 1, "the parent's glue stays");
    }

    /// A delegation that nobody can use once merged is not stored.
    #[test]
    fn a_delegation_nobody_can_use_is_not_stored() {
        let now = Instant::now();
        let store = store();
        let dead = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com"],
                Source::Parent,
                now,
                Duration::ZERO,
            ),
            vec![addresses(
                "ns1.example.com",
                1,
                Source::Additional,
                now,
                Duration::ZERO,
            )],
        )
        .unwrap();

        assert!(!put(&store, dead, now));
        assert!(store.is_empty());
    }

    /// Each zone counts its own turns, so a hundred choices in one zone leave the explore turns of
    /// another where they were (`05-ns-selection.md`). The zones the store does not hold share one
    /// counter, so each still gets turns past zero.
    #[test]
    fn two_zones_do_not_share_their_turns() {
        let store = Delegations::default();
        let now = Instant::now();
        assert!(put(&store, inside("example.com", now), now));
        assert!(put(&store, inside("example.org", now), now));
        for turn in 0..100 {
            assert_eq!(store.turn(&name("example.com")), turn);
        }
        assert_eq!(store.turn(&name("example.org")), 0);
        assert_eq!(store.turn(&name("example.net")), 0);
        assert_eq!(store.turn(&name("example.net")), 1);
        assert_eq!(store.turn(&name("example.edu")), 2);
    }

    /// A failed zone stays failed until the moment given, and only the zone named.
    #[test]
    fn a_failed_zone_is_remembered_until_its_time() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        put(&store, inside("example.net", now), now);

        let asked = inside("example.com", now).servers().value().clone();
        store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));

        assert!(store.failing(&name("example.com"), now));
        assert!(!store.failing(&name("example.com"), now + Duration::from_secs(61)));
        assert!(!store.failing(&name("example.net"), now));
        store.fail(&name("example.org"), &asked, now, Duration::from_secs(60));
        assert!(!store.failing(&name("example.org"), now), "a zone not held");
    }

    /// Each repeat doubles the mark, up to five minutes, and a useful reply starts again from the
    /// least (RFC 9520 section 3.2).
    #[test]
    fn a_failure_that_repeats_is_remembered_longer() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        let asked = inside("example.com", now).servers().value().clone();
        let fail = || store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
        assert_eq!(fail(), Some(Duration::from_secs(60)));
        assert_eq!(fail(), Some(Duration::from_secs(120)));
        assert_eq!(fail(), Some(Duration::from_secs(240)));
        assert_eq!(fail(), Some(Delegations::MOST_FAILURE));
        for _ in 0..40 {
            assert_eq!(fail(), Some(Delegations::MOST_FAILURE));
        }
        store.answered(&name("example.com"));
        assert_eq!(fail(), Some(Duration::from_secs(60)));
        let least = Duration::from_secs(1);
        assert_eq!(
            store.fail(&name("example.org"), &asked, now, least),
            None,
            "a zone not held"
        );
        store.answered(&name("example.com"));
        assert_eq!(
            store.fail(&name("example.com"), &asked, now, HOUR),
            Some(Delegations::MOST_FAILURE),
            "never past five minutes, whatever the caller asks. Found by review."
        );
    }

    /// Two failures at once each count a repeat, and the shorter one stored last does not
    /// shorten the mark. Found by review.
    #[test]
    fn a_later_failure_never_shortens_the_mark() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        let asked = inside("example.com", now).servers().value().clone();
        store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
        store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
        store.answered(&name("example.com"));
        store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
        assert!(store.failing(&name("example.com"), now + Duration::from_secs(100)));
    }

    /// The same servers in another order are the same NS set, so the mark stays. Found by review.
    #[test]
    fn a_reordered_ns_set_keeps_the_mark() {
        let now = Instant::now();
        let store = store();
        let names = ["ns1.example.com", "ns2.example.com"];
        let both = |order: [&str; 2]| {
            Delegation::new(
                name("example.com"),
                servers("example.com", &order, Source::Parent, now, HOUR),
                vec![
                    addresses(order[0], 1, Source::Additional, now, HOUR),
                    addresses(order[1], 1, Source::Additional, now, HOUR),
                ],
            )
            .unwrap()
        };
        assert!(put(&store, both(names), now));
        let asked = both(names).servers().value().clone();
        store.fail(&name("example.com"), &asked, now, HOUR);
        assert!(put(&store, both([names[1], names[0]]), now));
        assert!(store.failing(&name("example.com"), now));
        let reversed = both([names[1], names[0]]).servers().value().clone();
        assert!(
            store
                .fail(&name("example.com"), &reversed, now, HOUR)
                .is_some()
        );
    }

    /// A failed zone whose delegation died is still found for a name inside it, so the walk does
    /// not ask its parent (RFC 9520 section 3.3). A sibling and a zone above the closest are not.
    #[test]
    fn a_failed_zone_is_found_below_the_closest() {
        let now = Instant::now();
        let store = store();
        let short = Duration::from_secs(1);
        let child = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns1.example.com"],
                Source::Parent,
                now,
                short,
            ),
            vec![addresses(
                "ns1.example.com",
                1,
                Source::Additional,
                now,
                short,
            )],
        )
        .unwrap();
        assert!(put(&store, child, now));
        assert!(put(&store, inside("com", now), now));
        let asked = store
            .closest(&name("www.example.com"), RecordType::A, now)
            .unwrap()
            .servers()
            .value()
            .clone();
        store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));

        let later = now + Duration::from_secs(2);
        let closest = store
            .closest(&name("www.example.com"), RecordType::A, later)
            .unwrap();
        assert_eq!(closest.apex(), &name("com"), "the child's delegation died");
        assert_eq!(
            store.failing_zone(&name("www.example.com"), &name("com"), later),
            Some(name("example.com"))
        );
        assert_eq!(
            store.failing_zone(&name("www.other.com"), &name("com"), later),
            None
        );
        assert_eq!(
            store.failing_zone(&name("www.example.com"), &name("www.example.com"), later),
            None,
            "a failure above the closest zone is not read"
        );
    }

    /// The mark belongs to the servers that failed. A walk that asked an older NS set does not
    /// mark a newer one, and a new set clears the mark. Found by review.
    #[test]
    fn a_failure_belongs_to_the_servers_that_failed() {
        let now = Instant::now();
        let store = store();
        put(&store, inside("example.com", now), now);
        let old = inside("example.com", now).servers().value().clone();
        let other = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns2.example.com"],
                Source::Parent,
                now,
                HOUR,
            ),
            vec![addresses(
                "ns2.example.com",
                1,
                Source::Additional,
                now,
                HOUR,
            )],
        )
        .unwrap();
        let newer = other.servers().value().clone();

        store.fail(&name("example.com"), &newer, now, HOUR);
        assert!(
            !store.failing(&name("example.com"), now),
            "another set was asked"
        );

        store.fail(&name("example.com"), &old, now, HOUR);
        assert!(store.failing(&name("example.com"), now));
        put(&store, other, now);
        assert!(
            !store.failing(&name("example.com"), now),
            "new servers, no mark"
        );
    }

    /// A looked-up address is kept for a server the NS set names, where the zone that answered
    /// holds that name. The zone the server serves cannot plant one.
    #[test]
    fn a_looked_up_address_is_kept_only_with_its_proof() {
        let now = Instant::now();
        let store = store();
        let outside = Delegation::new(
            name("example.com"),
            servers(
                "example.com",
                &["ns.provider.net"],
                Source::Parent,
                now,
                HOUR,
            ),
            Vec::new(),
        )
        .unwrap();
        assert!(put(&store, outside, now));
        let found = || addresses("ns.provider.net", 1, Source::Answer, now, HOUR);

        assert!(
            !store.keep_address(&name("example.com"), found(), &name("example.com"), now),
            "the zone the server serves is not the zone that holds its name"
        );
        let glue = addresses("ns.provider.net", 1, Source::Additional, now, HOUR);
        assert!(
            !store.keep_address(&name("example.com"), glue, &name("provider.net"), now),
            "only an answer"
        );
        let unnamed = addresses("ns.other.net", 1, Source::Answer, now, HOUR);
        assert!(
            !store.keep_address(&name("example.com"), unnamed, &name("other.net"), now),
            "a server the NS set does not name"
        );

        assert!(store.keep_address(&name("example.com"), found(), &name("provider.net"), now));
        let held = store
            .closest(&name("www.example.com"), RecordType::A, now)
            .unwrap();
        assert_eq!(held.addresses_of(&name("ns.provider.net")), 1);
    }

    // Flushing and browsing.

    fn spread() -> Delegations {
        Delegations::with_shards(8, Delegations::DEFAULT_BYTES)
    }

    fn held(store: &Delegations, apex: &str) -> bool {
        store.is_cut(&name(apex))
    }

    /// A name takes its own cut and the closest cut above it, and the root's cut stays.
    #[test]
    fn a_flush_takes_the_cut_and_the_closest_cut_above() {
        let now = Instant::now();
        let store = spread();
        for apex in [".", "com", "example.com", "www.example.com", "other.com"] {
            assert!(put(&store, inside(apex, now), now), "{apex}");
        }
        assert_eq!(store.flush(&Flush::Name(name("www.example.com"))), 2);
        assert!(!held(&store, "www.example.com") && !held(&store, "example.com"));
        assert!(held(&store, "com") && held(&store, "other.com") && held(&store, "."));

        // With only the root's cut above, the root's cut stays.
        let store = spread();
        for apex in [".", "example"] {
            assert!(put(&store, inside(apex, now), now), "{apex}");
        }
        assert_eq!(store.flush(&Flush::Name(name("www.example"))), 1);
        assert!(held(&store, "."));
        assert_eq!(store.flush(&Flush::Name(name("www.example"))), 0);
        assert!(held(&store, "."));
    }

    /// `Below` takes the tree and the closest cut above, and `All` takes the root's cut too.
    #[test]
    fn below_takes_the_tree_and_all_takes_the_root() {
        let now = Instant::now();
        let store = spread();
        for apex in [
            ".",
            "com",
            "example.com",
            "a.example.com",
            "b.a.example.com",
            "net",
        ] {
            assert!(put(&store, inside(apex, now), now), "{apex}");
        }
        assert_eq!(store.flush(&Flush::Below(name("a.example.com"))), 3);
        assert!(held(&store, "com") && held(&store, "net") && held(&store, "."));
        assert_eq!(store.flush(&Flush::All), 3);
        assert!(store.is_empty());
        assert_eq!(store.accounted_bytes(), spread().accounted_bytes());
        // A flush of the root itself takes the root's cut.
        assert!(put(&store, inside(".", now), now));
        assert_eq!(store.flush(&Flush::Name(Name::root())), 1);
    }

    /// A browse shows the cut at the name with its servers and their addresses, counts the cuts
    /// below it per label, and does not make a zone look used.
    #[test]
    fn a_browse_shows_the_cut_and_counts_the_cuts_below() {
        let now = Instant::now();
        let store = spread();
        for apex in [
            "com",
            "example.com",
            "a.example.com",
            "b.a.example.com",
            "c.example.com",
        ] {
            assert!(put(&store, inside(apex, now), now), "{apex}");
        }
        let marks = |apex: &str| {
            let apex = name(apex);
            let shard = store.read(&apex);
            let held = shard.zones.get(&apex).expect("a held zone");
            (
                held.used.load(Ordering::Relaxed),
                held.uses.load(Ordering::Relaxed),
            )
        };
        let before = marks("example.com");
        let mut below = BelowNames::new();
        let later = now + Duration::from_secs(100);
        let (cut, totals) = store.survey(&name("example.com"), later, Some(&mut below));
        assert_eq!(
            marks("example.com"),
            before,
            "a browse made the zone look used"
        );
        let cut = cut.expect("the cut at example.com");
        assert_eq!(cut.ttl.seconds(), 3500);
        assert!(!cut.failing);
        assert_eq!(cut.servers.len(), 1);
        assert_eq!(cut.servers[0].name, name("ns1.example.com"));
        assert_eq!(cut.servers[0].addresses, [IpAddr::from([192, 0, 2, 0])]);
        let label = |text: &[u8]| tadoru_core::cached::Label::new(text).unwrap();
        assert_eq!(below.names_under(&label(b"a")), 2);
        assert_eq!(below.names_under(&label(b"c")), 1);
        assert_eq!(totals.cuts, 5);
        let (none, _) = store.survey(&name("www.example.com"), now, None);
        assert!(none.is_none());
    }
}
