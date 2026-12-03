//! The delegations the walk has learned, bounded.
//!
//! A map from the apex of a zone to its [`Delegation`], which is step 2 of the walk: find the
//! closest zone at or above a name whose servers are known. It is apart from the answer cache,
//! because nothing in it is ever served to a client and it is trusted by rank rather than by
//! arrival.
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
use crate::local_root::CopyGeneration;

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
    /// does not hold the zone Bogus after the attacker is gone.
    /// Newer evidence and the servers stay.
    pub fn forget_signer(&self, apex: &Name<'_>, failed: &Signer) {
        let apex = apex.clone().into_owned();
        self.write(&apex).forget_signer(&apex, failed);
    }

    /// Drop the DS evidence of each cut that the local copy of the root of `generation` gave, and
    /// say how many cuts lost it. The walk withdrew that copy. The servers of each cut stay, and
    /// so does evidence that a server gave, so the next chase of such a cut asks the root servers
    /// for its DS set.
    pub fn forget_copy_evidence(&self, generation: CopyGeneration) -> usize {
        self.shards
            .iter()
            .map(|shard| lock_write(shard).forget_copy_evidence(generation))
            .sum()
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

    /// Remove the cuts `flush` asks for, and say how many went.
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
    /// where the caller passes one. It reads the store and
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
    /// explore a slower server. One counter per zone rather than one for
    /// the store, so one busy zone cannot spend the explore turns of a quiet one.
    turns: AtomicU64,
    /// How many times in a row the zone failed with no useful reply between, which lengthens
    /// each mark (RFC 9520 section 3.2).
    repeats: AtomicU32,
}

impl Held {
    /// Drop the DS evidence of the zone at `apex`, and give the bytes that it held. The servers
    /// stay.
    fn forget_signer(&mut self, apex: &Name<'static>) -> usize {
        self.delegation = self.delegation.clone().without_signer();
        let bytes = self.delegation.heap_size() + apex.wire_len();
        let freed = self.bytes.saturating_sub(bytes);
        self.bytes = bytes;
        freed
    }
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
        self.bytes -= held.forget_signer(apex);
    }

    /// The DS evidence of each zone that the copy of `generation` gave, dropped, and how many
    /// zones lost it.
    fn forget_copy_evidence(&mut self, generation: CopyGeneration) -> usize {
        let mut forgotten = 0;
        for (apex, held) in &mut self.zones {
            if held.delegation.signer().copy() == Some(generation) {
                self.bytes -= held.forget_signer(apex);
                forgotten += 1;
            }
        }
        forgotten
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
mod tests;
