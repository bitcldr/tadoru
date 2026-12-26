//! What the chain of trust proved, one zone at a time, bounded.
//!
//! A map from the apex of a zone to its [`Link`]: the keys the chain validated there, or the reason
//! no chain reaches it. It is apart from the answer cache, as [`crate::Delegations`] is, because
//! nothing in it is served to a client and a link is about a zone rather than about one question.
//!
//! A hostile namespace writes into this store, because any zone can make a validator ask for the
//! keys of a zone below it. So the store has a byte budget, and a link past its share of a shard is
//! refused rather than stored.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use dns_proto::{Message, Name, Question, RData, RecordType, Ttl};
use tadoru_core::cached::Running;
use tadoru_core::{Fault, Flushes, RecordSet, Seen, Unsigned};

use crate::inflight::{InFlight, Joined};
use crate::local_root::{CopyGeneration, Installed};
use crate::request::Request;

/// How many entries an eviction looks at before choosing one, for the reason
/// [`crate::Delegations`] gives.
const SAMPLE: usize = 8;

/// How much of a shard one link may occupy, as a divisor of its budget. A shard of the smallest
/// size then holds several of the largest links it takes.
const LARGEST_SHARE: usize = 8;

/// What the chain proved about one zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// The apex DNSKEY set, validated by the parent's DS set or by an anchor.
    Secure { keys: RecordSet },
    /// No chain reaches this zone. Every zone below it is Insecure too, unless an anchor below it
    /// starts a new chain (RFC 4035 section 5.2).
    Insecure(Unsigned),
    /// The chain has to reach this zone and does not.
    Bogus(Fault),
    /// This name is not a cut. Its records are in the zone at `apex`.
    Inside { apex: Name<'static> },
}

impl Link {
    /// The bytes this link owns beyond its own size.
    fn heap_size(&self) -> usize {
        match self {
            Self::Secure { keys } => keys.heap_size(),
            Self::Inside { apex } => apex.wire_len(),
            Self::Insecure(_) | Self::Bogus(_) => 0,
        }
    }
}

/// What proved a link: an anchor, or the link of the zone above it.
#[derive(Debug, Clone, Copy)]
pub enum Above<'a> {
    /// A trust anchor at the zone itself. Nothing above bounds the link.
    Anchor,
    /// The parent zone whose DS set or denial the chase read, with the keys of its link.
    Zone(&'a Name<'a>),
    /// The same, where another route's store holds the parent, with its link as that store holds
    /// it. A private zone under a signed public name is the case: the forward's store holds the
    /// zone, and the ordinary route's store holds its parent.
    Held(&'a Name<'a>, &'a Proved),
}

impl Link {
    /// Whether this link can hang under `parent`. The chain runs down from an anchor through
    /// Secure links. A Secure zone, and a name proved inside its parent, need a Secure parent,
    /// whose keys signed the proof. An Insecure zone needs a parent that is not Bogus: a Secure
    /// one that proved no DS, or an Insecure one it inherits from. A Bogus zone can hang under
    /// anything a chase can reach. An `Inside` name is not a zone, so nothing hangs under it.
    fn follows(&self, parent: &Self) -> bool {
        match (self, parent) {
            (_, Self::Inside { .. }) => false,
            (Self::Secure { .. } | Self::Inside { .. }, parent) => {
                matches!(parent, Self::Secure { .. })
            }
            (Self::Insecure(_), parent) => !matches!(parent, Self::Bogus(_)),
            (Self::Bogus(_), _) => true,
        }
    }
}

/// A live link, until when it holds, the epoch of its store read before the read of the link, and
/// the local copy of the root whose evidence proved it or failed it, where a copy gave it.
#[derive(Debug, Clone)]
pub struct Proved {
    link: Arc<Link>,
    expires_at: Instant,
    epoch: Epoch,
    copy: Option<CopyGeneration>,
    decider: Option<Arc<Name<'static>>>,
}

impl Proved {
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// When the link dies. A link below this one, and an answer this link judged, lives no longer.
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// The epoch of the store before the link was read. What a chase proves from the link is
    /// stored only while it holds.
    pub fn epoch(&self) -> &Epoch {
        &self.epoch
    }

    /// The generation of the local copy of the root whose evidence proved or failed the link: the
    /// keys of the root, or the DS evidence of a zone. `None` where servers gave all of it.
    pub fn copy(&self) -> Option<CopyGeneration> {
        self.copy
    }

    /// The unsigned or failed zone above this one that decided the state, where nothing about the
    /// zone of the link itself was proved.
    pub fn decider(&self) -> Option<&Arc<Name<'static>>> {
        self.decider.as_ref()
    }
}

/// What a chain question got, handed to everybody who waited on it: the reply, or `None` where no
/// reply came.
pub type Heard = Option<Arc<ChainReply>>;

/// The count of flushes of one chain store when a chase began to read evidence from it, with the
/// count itself, so the evidence can tell whether a flush of that store came since.
///
/// One count per store, moved by [`Chain::flush_all`] before and after it removes links. A flush of
/// the chain stores, such as the probe of a negative trust anchor below its name, then fences the
/// evidence of those stores alone, and leaves the answer cache and the holds of chases as they
/// were.
///
/// An epoch read while a flush of its store runs holds nothing. Evidence read then
/// can come from a shard that the flush has not reached yet, and a link written from it can land in
/// a shard that the flush already passed, where it would survive the flush. Each store counts its
/// flushes with a [`Flushes`] of its own, whose mark of the flushes that run tells such a read, as
/// it does for the count of the server.
#[derive(Debug, Clone)]
pub struct Epoch {
    flushes: Arc<Flushes>,
    /// The count when it was read, and whether a flush ran then.
    seen: Seen,
}

impl Epoch {
    /// Whether this epoch was read while no flush ran, and no flush of the store came since.
    pub fn holds(&self) -> bool {
        !self.flushes.since(self.seen)
    }

    /// Whether two epochs are of one store, read at one count in one state.
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.flushes, &other.flushes) && self.seen == other.seen
    }
}

/// The epochs of the stores whose evidence one write of a link rests on, each read before that
/// evidence was read. The write holds only where every one of them holds.
#[derive(Debug, Clone, Default)]
pub struct Fence(Vec<Epoch>);

impl Fence {
    /// A fence of no epoch, which always holds.
    pub const EMPTY: Self = Self(Vec::new());

    /// Add `epoch`, where the fence does not hold it yet. Two epochs of one store at two counts
    /// both stay, and the fence then cannot hold: one of them was read before a flush that the other
    /// came after.
    pub fn add(&mut self, epoch: &Epoch) {
        if !self.0.iter().any(|held| held.same(epoch)) {
            self.0.push(epoch.clone());
        }
    }

    /// Add every epoch of `other`.
    pub fn join(&mut self, other: &Self) {
        for epoch in &other.0 {
            self.add(epoch);
        }
    }

    /// Whether every epoch holds.
    pub fn holds(&self) -> bool {
        self.0.iter().all(Epoch::holds)
    }
}

/// What makes a write of a link valid beyond the link above it: the [`Fence`] of the evidence that
/// proved it, and the count of flushes of the server that its resolution started under, where the
/// driver lends one. [`Chain::insert`] checks both under the lock of the shard it writes, so a
/// flush that ends between the check and the write cannot let the link through.
#[derive(Debug, Clone, Copy)]
pub struct Grounds<'a> {
    pub fence: &'a Fence,
    pub seen: Option<(Seen, &'a tadoru_core::Flushes)>,
    /// The zone above that decided the state ([`Proved::decider`]), which the store keeps with the
    /// link.
    pub decider: Option<&'a Arc<Name<'static>>>,
}

impl Grounds<'static> {
    /// No evidence to fence, for a caller that read none: a test, or a link put in by hand.
    pub const NONE: Self = Self {
        fence: &Fence::EMPTY,
        seen: None,
        decider: None,
    };
}

impl Grounds<'_> {
    /// Whether the write may go. Called under the write lock of the shard.
    fn holds(&self) -> bool {
        self.fence.holds() && !self.seen.is_some_and(|(seen, flushes)| flushes.since(seen))
    }
}

/// What bounds the use of a chain reply: when its TTL runs out, from its receipt, and the epoch of
/// the store it came through. A chase that heard it stores no link from it past either. It also
/// carries the local copy of the root that gave the reply, where one gave it: the link proved from
/// the reply keeps its generation, and a withdraw names its index.
#[derive(Debug, Clone)]
pub struct ReplyBound {
    expires_at: Instant,
    epoch: Epoch,
    copy: Option<Arc<Installed>>,
}

impl ReplyBound {
    /// A bound of `expires_at`, on the evidence of `chain` from now on, of a reply of a server.
    pub fn new(expires_at: Instant, chain: &Chain) -> Self {
        Self {
            expires_at,
            epoch: chain.epoch(),
            copy: None,
        }
    }

    /// When the TTL of the reply runs out. What a chase proves from it lives no longer.
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Whether no flush of the store of the reply came since its leader began to ask.
    pub fn holds(&self) -> bool {
        self.epoch.holds()
    }

    /// The epoch of the store of the reply, read before its leader asked.
    pub fn epoch(&self) -> &Epoch {
        &self.epoch
    }

    /// The generation of the local copy of the root that gave the reply, or `None` where a server
    /// gave it.
    pub fn copy(&self) -> Option<CopyGeneration> {
        self.copy.as_ref().map(|copy| copy.generation())
    }

    /// The local copy of the root that gave the reply, with the index that the walk read.
    pub fn copy_read(&self) -> Option<&Arc<Installed>> {
        self.copy.as_ref()
    }
}

/// The reply to a chain question, as its flight hands it on: the message, its bound, and the count
/// of flushes that the resolution of its leader started under. The bound holds the generation of
/// the local copy of the root that gave it, where one did, so every waiter hears that tag too.
///
/// A chase that did not ask uses the reply only within all three. A flush of the server since the
/// leader started, or of the store since the leader began to ask, makes it Stale. Its TTL counts
/// from its receipt, so a chase that reads it late does not start its life again.
#[derive(Debug)]
pub struct ChainReply {
    message: Message<'static>,
    bound: ReplyBound,
    seen: Option<Seen>,
    /// The bytes this reply holds in the budget of kept replies, where it may be kept open. It goes
    /// back when the last holder drops the reply.
    charge: Option<Charge>,
}

impl ChainReply {
    /// `message`, received at `received`, by a leader whose resolution started under `seen` and
    /// that began to ask in `epoch` of its store. It expires at its receipt plus the least TTL of
    /// the records a chase reads in it: the answers at the name asked, with their signatures, and
    /// the SOA, NSEC and NSEC3 records of the authority section, with theirs. A signature counts for
    /// no more than its Original TTL, which its set may not outlive. A record that no
    /// chase reads, such as an NS set that a server adds, does not shorten it. Where it holds none
    /// that a chase reads, it expires at its receipt, as one of TTL 0 does: it serves the chase
    /// that asked it alone.
    ///
    /// The OPT record and the additional section are dropped, because no chase reads them, so what
    /// is held is the question, the answers and the authorities.
    pub fn new(
        mut message: Message<'static>,
        received: Instant,
        seen: Option<Seen>,
        epoch: Epoch,
    ) -> Self {
        message.edns = None;
        message.additionals = Vec::new();
        let asked = message.questions.first().map(|question| &question.name);
        let proof = |rtype: RecordType| {
            matches!(
                rtype,
                RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
            )
        };
        let read = message
            .answers
            .iter()
            .filter(|record| Some(&record.name) == asked)
            .chain(message.authorities.iter().filter(|record| {
                proof(match &record.rdata {
                    RData::Rrsig(rrsig) => rrsig.type_covered(),
                    _ => record.record_type(),
                })
            }));
        let least = read
            .map(|record| match &record.rdata {
                RData::Rrsig(rrsig) => (record.ttl)
                    .min(Ttl::new(rrsig.original_ttl()).unwrap_or(Ttl::ZERO))
                    .seconds(),
                _ => record.ttl.seconds(),
            })
            .min()
            .unwrap_or(0);
        Self {
            bound: ReplyBound {
                expires_at: received + Duration::from_secs(u64::from(least)),
                epoch,
                copy: None,
            },
            message,
            seen,
            charge: None,
        }
    }

    /// The same reply, charged to the budget of kept replies of `chain` where it fits, so that its
    /// leader may keep its flight open ([`ChainReply::kept`]).
    #[must_use]
    pub fn charged(mut self, chain: &Chain) -> Self {
        self.charge = chain.kept.reserve(self.size_bound());
        self
    }

    /// The same reply, given by the local copy of the root `copy`, where that is `Some`.
    #[must_use]
    pub fn with_copy(mut self, copy: Option<Arc<Installed>>) -> Self {
        self.bound.copy = copy;
        self
    }

    /// The generation of the local copy of the root that gave the reply, or `None` where a server
    /// gave it.
    pub fn copy(&self) -> Option<CopyGeneration> {
        self.bound.copy()
    }

    /// Whether the reply is charged, so its leader may keep its flight open until its chase ends.
    pub fn kept(&self) -> bool {
        self.charge.is_some()
    }

    /// An upper bound on the bytes this reply holds behind its `Arc`: the block of the `Arc`, with
    /// the reply in it, each vector at its capacity, and the heap of each name and record at its
    /// capacity (`Name::heap_bound`, `Record::heap_bound`), each block rounded as the allocator
    /// rounds it (`dns_proto::heap_block`), so a vector with much room to spare is charged its room.
    /// `BLOCK` more for each record covers the bookkeeping that `heap_block` leaves out.
    fn size_bound(&self) -> usize {
        const BLOCK: usize = 64;
        let message = &self.message;
        let vector = |capacity: usize, element: usize| {
            dns_proto::heap_block(capacity.saturating_mul(element))
        };
        let record = size_of::<dns_proto::Record<'static>>();
        let vectors = [
            vector(message.questions.capacity(), size_of::<Question<'static>>()),
            vector(message.answers.capacity(), record),
            vector(message.authorities.capacity(), record),
            vector(message.additionals.capacity(), record),
        ]
        .into_iter()
        .fold(0usize, usize::saturating_add);
        let records = message.answers.iter().chain(&message.authorities);
        let heap = records.fold(0usize, |sum, record| {
            sum.saturating_add(record.heap_bound())
                .saturating_add(BLOCK)
        });
        let questions = message.questions.iter().fold(0usize, |sum, question| {
            sum.saturating_add(question.name.heap_bound())
        });
        dns_proto::heap_block(size_of::<Self>().saturating_add(2 * size_of::<usize>()))
            .saturating_add(vectors)
            .saturating_add(heap)
            .saturating_add(questions)
    }

    /// The message, for the chase that asked it.
    pub fn message(&self) -> &Message<'static> {
        &self.message
    }

    /// When the least TTL of the reply runs out. What a chase proves from it lives no longer.
    pub fn expires_at(&self) -> Instant {
        self.bound.expires_at
    }

    /// The bound of the reply, for the chase that hears it ([`crate::Chase::hear`]).
    pub fn bound(&self) -> ReplyBound {
        self.bound.clone()
    }

    /// The message, for a chase that did not ask it and whose resolution started under `seen`, or
    /// `None` where that chase must ask again: the flushes of the server moved between the two
    /// starts, the store was flushed since the leader began to ask, or the reply expired by `now`.
    /// Equality of counts, not order, because a count of flushes has no order. A chase that started
    /// before a flush the leader started after asks again too, which costs a query and nothing
    /// else.
    pub fn for_chase(&self, seen: Option<Seen>, now: Instant) -> Option<&Message<'static>> {
        (self.seen == seen && now < self.bound.expires_at && self.bound.holds())
            .then_some(&self.message)
    }
}

/// The bytes that kept chain replies hold, against a limit ([`Chain::KEPT_BYTES`] for the budget that
/// every store shares).
#[derive(Debug)]
pub struct KeptBytes {
    limit: usize,
    used: AtomicUsize,
}

/// The budget that every chain store shares, unless one is given its own ([`Chain::with_kept`]).
static KEPT: std::sync::LazyLock<Arc<KeptBytes>> =
    std::sync::LazyLock::new(|| Arc::new(KeptBytes::new(Chain::KEPT_BYTES)));

impl KeptBytes {
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    /// The bytes charged now.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Reserve `bytes`, or `None` where they do not fit. One atomic step decides, so two callers
    /// cannot pass the limit together, and no sum overflows.
    fn reserve(self: &Arc<Self>, bytes: usize) -> Option<Charge> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let after = used
                .checked_add(bytes)
                .filter(|after| *after <= self.limit)?;
            match self
                .used
                .compare_exchange_weak(used, after, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(Charge {
                        kept: Arc::clone(self),
                        bytes,
                    });
                }
                Err(now) => used = now,
            }
        }
    }
}

/// Bytes reserved in a [`KeptBytes`], given back when this drops.
#[derive(Debug)]
struct Charge {
    kept: Arc<KeptBytes>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.kept.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// The links one route learned.
///
/// One store per route, because a link that one route learned says nothing true about a zone that
/// another route answers for with other keys. That is split horizon.
#[derive(Debug)]
pub struct Chain {
    shards: Vec<RwLock<Shard>>,
    /// Where the entries' timestamps count from, so a use can be stored in an atomic.
    origin: Instant,
    /// Seeded once, per store, and randomly, for the reason [`crate::Delegations`] gives.
    hasher: RandomState,
    /// The budget it was built with.
    bytes: usize,
    /// One DNSKEY or DS question in flight per zone, however many answers wait for it.
    asking: Arc<InFlight<Heard>>,
    /// The counts of the flushes of this store ([`Epoch`]).
    flushes: Arc<Flushes>,
    /// The budget of the replies that the open flights keep, shared by every store by default.
    kept: Arc<KeptBytes>,
}

impl Chain {
    /// The budget of the ordinary route.
    ///
    /// A root DNSKEY set with its signature accounts for about 1 kilobyte, so this holds some four
    /// thousand zones. That is more than a homelab validates in a day.
    pub const DEFAULT_BYTES: usize = 4 * 1024 * 1024;

    /// The most bytes that the open flights of every chain store keep at once, together, in the
    /// replies they hold (`ChainReply::charged`). A leader whose reply does not fit finishes its
    /// flight at once, as it did before flights stayed open.
    pub const KEPT_BYTES: usize = 4 * 1024 * 1024;

    /// The budget of each `[[forward]]` route. Such a route answers for the zones under one name,
    /// so it holds far fewer links than the ordinary route.
    pub const FORWARD_BYTES: usize = 512 * 1024;

    /// The longest a Bogus link lives, however long the caller asks for. RFC 9520 section 3.2 sets
    /// five minutes as the most for a remembered failure, and `failure_ttl` has the same bound.
    pub const MOST_FAILURE: Duration = Duration::from_secs(300);

    /// How many distinct chain questions one route asks at once. A chain question waits on the
    /// network, and this bounds what a flood of new zones can hold open.
    pub const FLIGHTS: usize = 256;

    /// The smallest budget a shard is given. A shard of this size takes a link of 16 kibibytes,
    /// which is a DNSKEY set of some twenty RSA keys of 4096 bits with their signatures.
    const MIN_SHARD_BYTES: usize = 128 * 1024;

    /// The shard count when the machine cannot say how many cores it has.
    const FALLBACK_SHARDS: usize = 8;

    /// A store sized for this machine, with `bytes` to spend.
    pub fn new(bytes: usize) -> Self {
        let cores = std::thread::available_parallelism()
            .map_or(Self::FALLBACK_SHARDS, std::num::NonZeroUsize::get);
        Self::with_shards(cores.next_power_of_two(), bytes)
    }

    /// The same, with the shard count named. Fewer shards than asked for where the budget cannot
    /// give each one the smallest share, as [`crate::Delegations`] does.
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
            asking: Arc::new(InFlight::quiet(Self::FLIGHTS)),
            flushes: Arc::default(),
            kept: Arc::clone(&KEPT),
        }
    }

    /// The budget this store was built with.
    pub fn budget(&self) -> usize {
        self.bytes
    }

    /// The epoch of this store now, for the evidence that a chase begins to read from it. The count
    /// is read before the flushes that run, in the order of [`Flushes::seen`].
    pub fn epoch(&self) -> Epoch {
        Epoch {
            flushes: Arc::clone(&self.flushes),
            seen: self.flushes.seen(),
        }
    }

    /// The same store, charging the replies its flights keep open to `kept` in place of the budget
    /// that every store shares. For a test that counts what one store keeps.
    #[must_use]
    pub fn with_kept(mut self, kept: Arc<KeptBytes>) -> Self {
        self.kept = kept;
        self
    }

    /// Store what the chain proved about the zone at `apex`, for `lives` from `now`.
    ///
    /// `above` says what proved it. A link never outlives the link above it, so the new one ends no
    /// later than that one. A parent whose keys roll then takes the links of its children with it.
    /// The store refuses a link that breaks the chain, so a chase cannot store one by mistake:
    ///
    /// - The parent is not held live, or is not above `apex`. Nothing then bounds the link.
    /// - The parent's link cannot carry this one, which [`Link::follows`] says.
    /// - A Secure link whose keys are not the DNSKEY set at `apex`.
    /// - An `Inside` link whose zone is not the parent named in `above`.
    ///
    /// A Bogus link lives [`Self::MOST_FAILURE`] at most.
    ///
    /// The store also refuses a link whose `grounds` do not hold, or that a flush of this store
    /// reached between the read of its parent and its write. It checks both under the write lock of
    /// the shard, which a flush takes to remove from that shard. So a check that comes before a
    /// flush puts the link before the flush removes it, and a check after it refuses the link.
    /// Answers whether the link is held afterwards.
    pub fn insert(
        &self,
        apex: Name<'static>,
        link: Link,
        lives: Duration,
        above: Above<'_>,
        grounds: Grounds<'_>,
        now: Instant,
    ) -> bool {
        self.insert_with(apex, link, lives, above, grounds, None, now)
    }

    /// [`Chain::insert`], with the generation of the local copy of the root whose evidence proved or
    /// failed the link, where a copy gave it. The link keeps it, and a link that replaces it later
    /// keeps its own.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_with(
        &self,
        apex: Name<'static>,
        link: Link,
        lives: Duration,
        above: Above<'_>,
        grounds: Grounds<'_>,
        copy: Option<CopyGeneration>,
        now: Instant,
    ) -> bool {
        // Before the parent is read, so a flush that removes the parent before the write fences
        // the write too.
        let own = self.epoch();
        let fits = match (&link, above) {
            (Link::Secure { keys }, _) => {
                keys.rtype() == RecordType::DNSKEY && *keys.name() == apex
            }
            (Link::Inside { apex: zone }, Above::Zone(parent) | Above::Held(parent, _)) => {
                zone == parent
            }
            (Link::Inside { .. }, Above::Anchor) => false,
            (Link::Insecure(_) | Link::Bogus(_), _) => true,
        };
        if !fits {
            return false;
        }
        let lives = match link {
            Link::Bogus(_) => lives.min(Self::MOST_FAILURE),
            _ => lives,
        };
        let mut expires_at = now + lives;
        let parent = match above {
            Above::Anchor => None,
            Above::Zone(parent) => {
                let Some(held) = self.get(parent, now) else {
                    return false;
                };
                Some((parent, held))
            }
            Above::Held(parent, held) if held.expires_at > now => Some((parent, held.clone())),
            Above::Held(..) => return false,
        };
        // The epoch that the parent was read in, from this store or from another.
        let mut read = None;
        if let Some((parent, held)) = parent {
            if !strictly_below(&apex, parent) {
                return false;
            }
            if !link.follows(held.link()) {
                return false;
            }
            expires_at = expires_at.min(held.expires_at);
            read = Some(held.epoch);
        }
        if expires_at <= now {
            return false;
        }
        let tick = self.tick(now);
        #[cfg(test)]
        pause::before_write(self, &apex);
        let mut shard = self.write(&apex);
        if !(own.holds() && read.is_none_or(|read| read.holds()) && grounds.holds()) {
            return false;
        }
        let from = (copy, grounds.decider.cloned());
        shard.put(apex, link, from, expires_at, now, tick)
    }

    /// The live link at `apex`, where the store holds one, with the epoch of the store read before
    /// the link.
    pub fn get(&self, apex: &Name<'_>, now: Instant) -> Option<Proved> {
        let epoch = self.epoch();
        let tick = self.tick(now);
        let apex = apex.clone().into_owned();
        self.read(&apex).live(&apex, now, tick, epoch)
    }

    /// Join the single flight of one chain question, which a driver asks with DO and CD set.
    ///
    /// Fifty answers under one cold zone then send one DNSKEY question for it, not fifty. The
    /// leader asks, and it stores what its chase proved **before** it hands the reply on. The
    /// chase of the pipeline hands it on with [`crate::Leader::answer`] where another chase may use
    /// it now, and keeps the [`crate::Answered`] flight open until it ends, so a chase that joins
    /// late is a waiter and reads the reply at once. Otherwise, and in the walk, it hands it on with
    /// [`crate::Leader::finish`], which forgets the question. A waiter uses a reply only under the
    /// count of flushes of its own resolution, before the end of its TTL and while the store was not
    /// flushed since ([`ChainReply::for_chase`]), and asks alone otherwise. Its step reads the store
    /// first, so the link one chase proved is not proved again by each waiter. A waiter whose
    /// channel closes with nothing on it had a leader that went away without a reply, and it joins
    /// again. That is the order `resolver::inflight` asks of the answer cache.
    pub fn ask(&self, question: &Question<'_>) -> Joined<Heard> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..Request::new(question.clone().into_owned())
        };
        self.asking.join(&request)
    }

    /// Remove the links a flush names, and answer how many went.
    ///
    /// Every link at and below the name, or every link there is. A link above the name stays: it is
    /// another zone's, and the chain of trust asks for it again on its own. So an operator whose
    /// zone owner fixed a broken DS set has a way out that does not wait for `failure_ttl`.
    ///
    /// `Flush::Name` reaches the names below it too, unlike the answer cache, where a name is one
    /// answer. A link below this one rests on it. Leaving it lets a later answer trust a child
    /// whose parent nobody proved again.
    ///
    /// It moves the epoch of the store before and after it removes anything, and marks itself as
    /// running between the two ([`Epoch`]). So no reply of the store from before it serves a chase
    /// after it, and a chase that read evidence before it, or while it ran, stores no link from that
    /// evidence.
    ///
    /// This store alone. A flush of several stores goes through [`Chain::flush_all`], so that one
    /// mark covers them all: one call of this per store leaves the race between stores that
    /// `flush_all` closes.
    pub fn flush(&self, flush: &tadoru_core::cached::Flush) -> usize {
        Self::flush_all([self], flush)
    }

    /// [`Chain::flush`] over every store of `stores` at once, and how many links went in all.
    ///
    /// Every store is marked as flushing before any removal, and every mark ends after the last
    /// removal. One flush after another would leave a race between the
    /// stores: a chase could write a child into a store that the flush already passed, from a parent
    /// of a store that the flush had not reached yet, and the child would survive. With one mark over
    /// all of them, an epoch of any store read during the flush holds nothing, and one read before it
    /// no longer holds after its first move.
    pub fn flush_all<'a>(
        stores: impl IntoIterator<Item = &'a Chain>,
        flush: &tadoru_core::cached::Flush,
    ) -> usize {
        let stores: Vec<&Chain> = stores.into_iter().collect();
        // Dropped at the end, after every removal, or on an unwind.
        let _marks: Vec<Running<'_>> = stores.iter().map(|store| store.flushes.begin()).collect();
        stores
            .iter()
            .map(|store| {
                let removed = store.remove(flush);
                #[cfg(test)]
                pause::after_removal(store, flush);
                removed
            })
            .sum()
    }

    /// The removal of [`Chain::flush`].
    fn remove(&self, flush: &tadoru_core::cached::Flush) -> usize {
        use tadoru_core::cached::Flush;
        let name = match flush {
            Flush::All => {
                return self
                    .shards
                    .iter()
                    .map(|shard| lock_write(shard).clear())
                    .sum();
            }
            Flush::Below(name) | Flush::Name(name) => name,
        };
        self.shards
            .iter()
            .map(|shard| lock_write(shard).flush_where(|apex| apex.is_subdomain_of(name)))
            .sum()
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

impl Default for Chain {
    fn default() -> Self {
        Self::new(Self::DEFAULT_BYTES)
    }
}

/// Whether `name` is below `zone` and is not `zone` itself.
fn strictly_below(name: &Name<'_>, zone: &Name<'_>) -> bool {
    name != zone && name.is_subdomain_of(zone)
}

/// A read lock that survives a writer that panicked. The data is plain values, and a panic in the
/// middle of an insert leaves a shard that is still a set of valid links.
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

/// One slice of the store, with its own lock and its own share of the budget.
///
/// `sample` holds the same keys as `zones`, so eviction can reach an entry without walking the
/// map. Each entry records where its key sits, so removing one costs nothing. The two agree at all
/// times, as they do in [`crate::Delegations`].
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
    link: Arc<Link>,
    expires_at: Instant,
    /// The generation of the local copy of the root whose evidence proved or failed the link.
    copy: Option<CopyGeneration>,
    /// [`Proved::decider`].
    decider: Option<Arc<Name<'static>>>,
    slot: usize,
    /// What this entry accounts for, so replacing it gives back the right number.
    bytes: usize,
    /// When a chase last used it, in milliseconds since the store was built. Atomic, because a
    /// lookup holds the read lock.
    used: AtomicU64,
    /// How many times a chase used it, saturating. What eviction reads first.
    uses: AtomicU32,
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
    /// list is memory this shard owns.
    fn accounted_bytes(&self) -> usize {
        self.bytes
            + self.zones.capacity() * size_of::<(Arc<Name<'static>>, Held)>()
            + self.sample.capacity() * size_of::<Arc<Name<'static>>>()
    }

    fn live(&self, apex: &Name<'static>, now: Instant, tick: u64, epoch: Epoch) -> Option<Proved> {
        let held = self.zones.get(apex)?;
        if held.expires_at <= now {
            return None;
        }
        held.used.store(tick, Ordering::Relaxed);
        // Saturating rather than wrapping, so the busiest zone is never the first one evicted.
        let uses = held.uses.load(Ordering::Relaxed);
        held.uses.store(uses.saturating_add(1), Ordering::Relaxed);
        Some(Proved {
            link: Arc::clone(&held.link),
            expires_at: held.expires_at,
            epoch,
            copy: held.copy,
            decider: held.decider.clone(),
        })
    }

    /// Store `link`, with the generation of the copy of the root that gave its evidence, and the
    /// zone above that decided its state.
    fn put(
        &mut self,
        apex: Name<'static>,
        link: Link,
        (copy, decider): (Option<CopyGeneration>, Option<Arc<Name<'static>>>),
        expires_at: Instant,
        now: Instant,
        tick: u64,
    ) -> bool {
        // The key and the link each sit in an allocation of their own, with the two counts of an
        // `Arc`. The map and the sample list share the key, and their slots are in the tables. The
        // name of the decider counts whole here, although links can share it.
        let decider_bytes = decider.as_ref().map_or(0, |decider| {
            decider.wire_len() + size_of::<Name<'static>>() + 2 * size_of::<usize>()
        });
        let bytes = link.heap_size()
            + decider_bytes
            + apex.wire_len()
            + size_of::<Link>()
            + size_of::<Name<'static>>()
            + 4 * size_of::<usize>();
        if bytes > self.budget / LARGEST_SHARE {
            return false;
        }
        match self.zones.get_mut(&apex) {
            Some(held) => {
                // A link that died is being replaced, so the uses it earned belong to what died.
                if held.expires_at <= now {
                    held.uses.store(0, Ordering::Relaxed);
                }
                self.bytes = self.bytes - held.bytes + bytes;
                held.link = Arc::new(link);
                held.copy = copy;
                held.decider = decider;
                held.expires_at = expires_at;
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
                        link: Arc::new(link),
                        expires_at,
                        copy,
                        decider,
                        slot,
                        bytes,
                        used: AtomicU64::new(tick),
                        uses: AtomicU32::new(0),
                    },
                );
                self.bytes += bytes;
            }
        }
        self.evict_to_budget(&apex, now, tick);
        self.zones.contains_key(&apex)
    }

    /// Drop zones until the shard fits its budget, never the one just stored. The chase that
    /// stored it is about to read it.
    fn evict_to_budget(&mut self, keep: &Name<'static>, now: Instant, tick: u64) {
        while self.accounted_bytes() > self.budget {
            // A map does not give its buckets back when entries leave, so a shard far below what
            // it once held is over its budget in empty buckets.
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
    /// A dead link goes first. Then the one used least often, then the deepest, then the least
    /// recently used. A flood looks like this here: a hostile zone answers every name with a
    /// delegation to a new signed zone below it, and each of those zones is used once. The zones a
    /// network relies on, the root and the top-level domains first, are read by every chase that
    /// goes through them, so the count of uses tells them apart.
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
            let value = (
                held.expires_at > now,
                held.uses.load(Ordering::Relaxed),
                std::cmp::Reverse(key.label_count()),
                held.used.load(Ordering::Relaxed),
            );
            if worst.as_ref().is_none_or(|(seen, _)| value < *seen) {
                worst = Some((value, key));
            }
        }
        // Eight draws can all land on the zone being kept where the shard holds only a few.
        worst
            .map(|(_, key)| key)
            .or_else(|| self.sample.iter().find(|key| ***key != *keep))
            .map(Arc::clone)
    }

    /// A number to index the sample list with, for the reason [`crate::Delegations`] gives.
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

    /// Drop every zone `doomed` names, and answer how many went.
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

    /// Drop every zone, and answer how many went.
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

/// What eviction compares, lowest first: live, then used more often, then shallower, then more
/// recently used.
type Worth = (bool, u32, std::cmp::Reverse<usize>, u64);

/// Pauses at two points of a store, for the tests that hold a write or a flush there: before the
/// write lock of [`Chain::insert`], and after the removal of [`Chain::flush`], before its end.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod pause {
    use std::sync::{Arc, Condvar, Mutex, PoisonError};
    use std::time::Duration;

    use dns_proto::Name;
    use tadoru_core::cached::Flush;

    use super::Chain;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Point {
        Write,
        Removal,
    }

    /// Where a pause stops: the point, the name, and the address of the store.
    type Place = (Point, Name<'static>, usize);

    #[derive(Debug, Default)]
    struct Gate {
        /// Whether the code reached the pause, and whether the test released it.
        state: Mutex<(bool, bool)>,
        turn: Condvar,
    }

    static GATES: Mutex<Vec<(Place, Arc<Gate>)>> = Mutex::new(Vec::new());

    /// A pause that a test holds. Dropping it releases the pause and forgets it, so a test whose
    /// assert fails leaves no thread held.
    #[derive(Debug)]
    pub(crate) struct Pause {
        place: Place,
        gate: Arc<Gate>,
    }

    impl Pause {
        /// A pause of `chain` before it takes the write lock for `apex`.
        pub(crate) fn before_write(chain: &Chain, apex: &Name<'_>) -> Self {
            Self::at((Point::Write, apex.clone().into_owned(), address(chain)))
        }

        /// A pause of `chain` after it removed what a flush at `name` names, before the flush
        /// ends.
        pub(crate) fn after_removal(chain: &Chain, name: &Name<'_>) -> Self {
            Self::at((Point::Removal, name.clone().into_owned(), address(chain)))
        }

        fn at(place: Place) -> Self {
            let gate = Arc::new(Gate::default());
            GATES
                .lock()
                .unwrap()
                .push((place.clone(), Arc::clone(&gate)));
            Self { place, gate }
        }

        /// Wait until the code reaches the pause, ten seconds at most.
        pub(crate) fn reached(&self) {
            self.reached_within(Duration::from_secs(10));
        }

        /// Wait until the code reaches the pause, `limit` at most. The lock of the gate goes
        /// before the assert, so a pause that is never reached leaves the gate whole, and the drop
        /// of the pause can still release it.
        fn reached_within(&self, limit: Duration) {
            let state = self
                .gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let (state, waited) = self
                .gate
                .turn
                .wait_timeout_while(state, limit, |(arrived, _)| !*arrived)
                .unwrap_or_else(PoisonError::into_inner);
            let arrived = state.0 && !waited.timed_out();
            drop(state);
            assert!(arrived, "the pause was reached");
        }

        /// Let the code go on. A poisoned gate is released too, because a drop during an unwind
        /// calls it.
        pub(crate) fn release(&self) {
            self.gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .1 = true;
            self.gate.turn.notify_all();
        }
    }

    impl Drop for Pause {
        fn drop(&mut self) {
            self.release();
            if let Ok(mut gates) = GATES.lock() {
                gates.retain(|(place, _)| *place != self.place);
            }
        }
    }

    fn address(chain: &Chain) -> usize {
        std::ptr::from_ref(chain) as usize
    }

    /// Stop here where a test holds a pause of `chain` before the write of `apex`.
    pub(super) fn before_write(chain: &Chain, apex: &Name<'_>) {
        wait(&(Point::Write, apex.clone().into_owned(), address(chain)));
    }

    /// Stop here where a test holds a pause of `chain` after the removal of `flush`.
    pub(super) fn after_removal(chain: &Chain, flush: &Flush) {
        let name = match flush {
            Flush::All => Name::root(),
            Flush::Below(name) | Flush::Name(name) => name.clone(),
        };
        wait(&(Point::Removal, name, address(chain)));
    }

    fn wait(place: &Place) {
        let gate = GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(held, _)| held == place)
            .map(|(_, gate)| Arc::clone(gate));
        let Some(gate) = gate else {
            return;
        };
        let mut state = gate.state.lock().unwrap();
        state.0 = true;
        gate.turn.notify_all();
        while !state.1 {
            state = gate.turn.wait(state).unwrap();
        }
    }

    /// A pause that is never reached fails its wait, and its drop during that unwind releases the
    /// gate and forgets the place, so the test that failed holds no thread and leaves no pause for
    /// the next one. The write at that place then goes through at once. Break:
    /// assert with the lock of the gate held, and release with `unwrap`: the drop panics during the
    /// unwind, and the test process aborts.
    #[test]
    fn a_pause_that_is_never_reached_lets_go_when_it_fails() {
        let chain = Chain::default();
        let apex = Name::from_text("never.barrier.test").unwrap();
        let pause = Pause::before_write(&chain, &apex);
        let gate = Arc::clone(&pause.gate);
        let place = pause.place.clone();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            pause.reached_within(Duration::from_millis(20));
        }));
        assert!(failed.is_err(), "the wait failed");
        let state = *gate.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(state, (false, true), "not reached, and released");
        let held = GATES.lock().unwrap().iter().any(|(held, _)| *held == place);
        assert!(!held, "the place is forgotten");
        before_write(&chain, &apex);
    }
}

#[cfg(test)]
mod tests;
