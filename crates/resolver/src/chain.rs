//! What the chain of trust proved, one zone at a time, bounded.
//!
//! A map from the apex of a zone to its [`Link`]: the keys the chain validated there, or the reason
//! no chain reaches it. It is apart from the answer cache, as [`crate::Delegations`] is, because
//! nothing in it is served to a client and a link is about a zone rather than about one question.
//! See `docs/07-dnssec-validation/01-chain-of-trust.md`.
//!
//! A hostile namespace writes into this store, because any zone can make a validator ask for the
//! keys of a zone below it. So the store has a byte budget, and a link past its share of a shard is
//! refused rather than stored.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use dns_proto::{Message, Name, Question, RData, RecordType};
use tadoru_core::cached::Seen;
use tadoru_core::{Fault, RecordSet, Unsigned};

use crate::inflight::{InFlight, Joined};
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
    /// A trust anchor at the zone itself (`04-trust-anchors.md`). Nothing above bounds the link.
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

/// A live link, until when it holds, and the epoch of its store read before the read of the link.
#[derive(Debug, Clone)]
pub struct Proved {
    link: Arc<Link>,
    expires_at: Instant,
    epoch: Epoch,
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
    /// stored only while it holds (11.05 task 4g).
    pub fn epoch(&self) -> &Epoch {
        &self.epoch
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
/// An epoch read while a flush of its store runs holds nothing (11.05 task 4f). Evidence read then
/// can come from a shard that the flush has not reached yet, and a link written from it can land in
/// a shard that the flush already passed, where it would survive the flush. The count of the flushes
/// that run tells such a read, where two flushes at once leave the count itself even.
#[derive(Debug, Clone)]
pub struct Epoch {
    flushing: Arc<Flushing>,
    /// The count when it was read, or `None` where a flush ran then.
    at: Option<u64>,
}

impl Epoch {
    /// Whether this epoch was read while no flush ran, and no flush of the store came since.
    pub fn holds(&self) -> bool {
        self.at
            .is_some_and(|at| self.flushing.count.load(Ordering::SeqCst) == at)
    }

    /// Whether two epochs are of one store, read at one count.
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.flushing, &other.flushing) && self.at == other.at
    }
}

/// The two counts of the flushes of one store: how many began or ended, and how many run now.
#[derive(Debug, Default)]
struct Flushing {
    count: AtomicU64,
    running: AtomicU64,
}

/// One step of the counts of a flush, or of the read of an epoch. The orders below are the whole
/// protocol, and the test of every order runs them step by step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A flush marks itself running.
    Mark,
    /// A flush moves the count.
    Move,
    /// A flush ends its mark.
    Unmark,
}

impl Flushing {
    /// The start of a flush: the mark comes before the move, so a read that sees the moved count
    /// sees the mark too.
    const START: [Part; 2] = [Part::Mark, Part::Move];

    /// The end of a flush: the move comes before the end of the mark, so a read that sees no mark
    /// sees the moved count.
    const END: [Part; 2] = [Part::Move, Part::Unmark];

    fn step(&self, part: Part) {
        match part {
            Part::Mark => self.running.fetch_add(1, Ordering::SeqCst),
            Part::Move => self.count.fetch_add(1, Ordering::SeqCst),
            Part::Unmark => self.running.fetch_sub(1, Ordering::SeqCst),
        };
    }

    /// The read of an epoch: the count, then whether a flush runs. In the opposite order of the
    /// start, so a read that sees the count a flush moved sees its mark.
    const READ: [Look; 2] = [Look::Count, Look::Running];

    fn look(&self, look: Look, reading: &mut Reading) {
        match look {
            Look::Count => reading.at = Some(self.count.load(Ordering::SeqCst)),
            Look::Running => reading.running = self.running.load(Ordering::SeqCst) != 0,
        }
    }

    /// The epoch now, or `None` where a flush runs.
    fn read(&self) -> Option<u64> {
        let mut reading = Reading::default();
        for look in Self::READ {
            self.look(look, &mut reading);
        }
        reading.epoch()
    }
}

/// One step of the read of an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    Count,
    Running,
}

/// What the read of an epoch saw so far.
#[derive(Debug, Default)]
struct Reading {
    at: Option<u64>,
    running: bool,
}

impl Reading {
    /// The count it saw, where it saw no flush that runs.
    fn epoch(&self) -> Option<u64> {
        self.at.filter(|_| !self.running)
    }
}

/// One flush of a store from its start to its end. The start moves the count and marks the flush
/// as running. The end, in `drop`, moves the count again and ends the mark, so a removal that
/// unwinds still ends it, and the store does not stay flushing for good.
#[derive(Debug)]
struct Mark<'a>(&'a Flushing);

impl<'a> Mark<'a> {
    fn new(flushing: &'a Flushing) -> Self {
        for part in Flushing::START {
            flushing.step(part);
        }
        Self(flushing)
    }
}

impl Drop for Mark<'_> {
    fn drop(&mut self) {
        for part in Flushing::END {
            self.0.step(part);
        }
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
/// flush that ends between the check and the write cannot let the link through (11.05 task 4f).
#[derive(Debug, Clone, Copy)]
pub struct Grounds<'a> {
    pub fence: &'a Fence,
    pub seen: Option<(Seen, &'a tadoru_core::Flushes)>,
}

impl Grounds<'static> {
    /// No evidence to fence, for a caller that read none: a test, or a link put in by hand.
    pub const NONE: Self = Self {
        fence: &Fence::EMPTY,
        seen: None,
    };
}

impl Grounds<'_> {
    /// Whether the write may go. Called under the write lock of the shard.
    fn holds(&self) -> bool {
        self.fence.holds() && !self.seen.is_some_and(|(seen, flushes)| flushes.since(seen))
    }
}

/// What bounds the use of a chain reply: when its TTL runs out, from its receipt, and the epoch of
/// the store it came through. A chase that heard it stores no link from it past either.
#[derive(Debug, Clone)]
pub struct ReplyBound {
    expires_at: Instant,
    epoch: Epoch,
}

impl ReplyBound {
    /// A bound of `expires_at`, on the evidence of `chain` from now on.
    pub fn new(expires_at: Instant, chain: &Chain) -> Self {
        Self {
            expires_at,
            epoch: chain.epoch(),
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
}

/// The reply to a chain question, as its flight hands it on: the message, its bound, and the count
/// of flushes that the resolution of its leader started under.
///
/// A chase that did not ask uses the reply only within all three (`11-console-parity/05-resolver-
/// and-forwarders.md`, tasks 4c and 4d). A flush of the server since the leader started, or of the
/// store since the leader began to ask, makes it Stale. Its TTL counts from its receipt, so a chase
/// that reads it late does not start its life again.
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
    /// the SOA, NSEC and NSEC3 records of the authority section, with theirs. A record that no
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
        let least = read.map(|record| record.ttl.seconds()).min().unwrap_or(0);
        Self {
            bound: ReplyBound {
                expires_at: received + Duration::from_secs(u64::from(least)),
                epoch,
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
    flushing: Arc<Flushing>,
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
            flushing: Arc::default(),
            kept: Arc::clone(&KEPT),
        }
    }

    /// The budget this store was built with.
    pub fn budget(&self) -> usize {
        self.bytes
    }

    /// The epoch of this store now, for the evidence that a chase begins to read from it. The count
    /// is read before the flushes that run: a flush marks itself running before it moves the count,
    /// so a read of the count it moved sees the mark.
    pub fn epoch(&self) -> Epoch {
        Epoch {
            flushing: Arc::clone(&self.flushing),
            at: self.flushing.read(),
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
    /// flush puts the link before the flush removes it, and a check after it refuses the link (11.05
    /// task 4f). Answers whether the link is held afterwards.
    pub fn insert(
        &self,
        apex: Name<'static>,
        link: Link,
        lives: Duration,
        above: Above<'_>,
        grounds: Grounds<'_>,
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
        shard.put(apex, link, expires_at, now, tick)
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

    /// Remove the links a flush names, and answer how many went
    /// (`06-advanced-cache/04-cache-api.md`).
    ///
    /// Every link at and below the name, or every link there is. A link above the name stays: it is
    /// another zone's, and the chain of trust asks for it again on its own. So an operator whose
    /// zone owner fixed a broken DS set has a way out that does not wait for `failure_ttl`
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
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
    /// removal (11.05 task 4g, CE-P-001). One flush after another would leave a race between the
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
        let _marks: Vec<Mark<'_>> = stores
            .iter()
            .map(|store| Mark::new(&store.flushing))
            .collect();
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
        })
    }

    fn put(
        &mut self,
        apex: Name<'static>,
        link: Link,
        expires_at: Instant,
        now: Instant,
        tick: u64,
    ) -> bool {
        // The key and the link each sit in an allocation of their own, with the two counts of an
        // `Arc`. The map and the sample list share the key, and their slots are in the tables.
        let bytes = link.heap_size()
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
    /// the next one (review CE-C-002). The write at that place then goes through at once. Break:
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, RData, Record, RecordType, Ttl};
    use tadoru_core::cached::Flush;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// A DNSKEY set at `apex` of `count` keys, each `length` bytes long.
    fn keys(apex: &str, count: u8, length: usize) -> Link {
        let records = (0..count)
            .map(|n| {
                let key = Dnskey::new(
                    DnskeyFlags::new(0x0101),
                    Dnskey::PROTOCOL,
                    Algorithm::ED25519,
                    vec![n; length],
                );
                Record::new(
                    name(apex),
                    Class::IN,
                    Ttl::new(3600).unwrap(),
                    RData::Dnskey(key),
                )
            })
            .collect();
        Link::Secure {
            keys: RecordSet::new(records).unwrap(),
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    fn insecure() -> Link {
        Link::Insecure(Unsigned::Proved)
    }

    #[test]
    fn a_link_is_held_until_it_expires() {
        let now = Instant::now();
        let chain = Chain::default();
        assert!(chain.insert(
            name("."),
            keys(".", 2, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));

        let found = chain.get(&name("."), now).expect("the root");
        assert_eq!(*found.link(), keys(".", 2, 32));
        assert_eq!(found.expires_at(), now + HOUR);
        assert!(
            chain.get(&name("."), now + HOUR).is_none(),
            "dead at its end"
        );
        assert!(chain.get(&name("com"), now).is_none());
    }

    /// A link ends no later than the link above it, so a parent whose keys roll takes its
    /// children with it.
    #[test]
    fn a_link_never_outlives_the_link_above_it() {
        let now = Instant::now();
        let chain = Chain::default();
        let short = Duration::from_secs(60);
        assert!(chain.insert(
            name("."),
            keys(".", 1, 32),
            short,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(chain.insert(
            name("com"),
            keys("com", 1, 32),
            HOUR,
            Above::Zone(&name(".")),
            Grounds::NONE,
            now
        ));
        assert!(chain.insert(
            name("example.com"),
            insecure(),
            HOUR,
            Above::Zone(&name("com")),
            Grounds::NONE,
            now
        ));

        assert_eq!(
            chain.get(&name("com"), now).unwrap().expires_at(),
            now + short
        );
        let child = chain.get(&name("example.com"), now).unwrap();
        assert_eq!(
            child.expires_at(),
            now + short,
            "the root bounds the grandchild too"
        );
    }

    /// A flush removes the link at a name, or every link at and below it, or every link there is.
    /// A link above the name stays: it is another zone's, and a chase asks for it again on its own.
    /// A fence of the one epoch `epoch`.
    fn fence_of(epoch: &Epoch) -> Fence {
        let mut fence = Fence::default();
        fence.add(epoch);
        fence
    }

    /// The check of a write and its put are one step under the lock of the shard, so a flush that
    /// runs to its end between the old place of the check and the write stops the write (11.05 task
    /// 4f, CR-C-002). A thread inserts a link and pauses before the write lock, and the test moves
    /// one input of the check alone:
    ///
    /// - own: a flush of the store that the link goes into, with no fence and no count;
    /// - fence: a flush of another store, whose epoch the fence holds;
    /// - count: the count of flushes of the server, moved twice, with no store flushed.
    ///
    /// Then the release: the link is not stored. Control: the same with nothing moved, and it is.
    /// Breaks, each of which makes its case store: drop the check of the own epoch, of the fence,
    /// or of the count, or make the whole check before the pause.
    #[test]
    fn a_flush_between_the_check_and_the_write_stores_nothing() {
        let now = Instant::now();
        let zone = name("write.barrier.test");
        for case in ["own", "fence", "count"] {
            for moved in [false, true] {
                let store = Chain::default();
                let other = Chain::default();
                let flushes = tadoru_core::Flushes::default();
                let fence = match case {
                    "fence" => fence_of(&other.epoch()),
                    _ => Fence::default(),
                };
                let grounds = Grounds {
                    fence: &fence,
                    seen: (case == "count").then(|| (flushes.seen(), &flushes)),
                };
                std::thread::scope(|scope| {
                    let pause = pause::Pause::before_write(&store, &zone);
                    let writer = scope.spawn(|| {
                        store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now)
                    });
                    pause.reached();
                    if moved {
                        match case {
                            "own" => {
                                store.flush(&Flush::Below(name("elsewhere.test")));
                            }
                            "fence" => {
                                other.flush(&Flush::All);
                            }
                            _ => {
                                flushes.moved();
                                flushes.moved();
                            }
                        }
                    }
                    pause.release();
                    let stored = writer.join().unwrap();
                    assert_eq!(stored, !moved, "{case} {moved}: the answer of the write");
                    assert_eq!(
                        store.get(&zone, now).is_some(),
                        !moved,
                        "{case} {moved}: the link"
                    );
                });
            }
        }
    }

    /// A flush that removes the parent between its read in `insert` and the write of the child
    /// stops the child, which would hang in the store under no parent (11.05 task 4f). Control: no
    /// flush, and the child is stored under its parent. Break: drop the check of the epoch that
    /// `insert` reads before the parent, and the child is stored alone.
    #[test]
    fn a_flush_between_the_parent_read_and_the_write_stores_nothing() {
        let now = Instant::now();
        let parent = name("parent.barrier.test");
        let child = name("child.parent.barrier.test");
        for flushed in [false, true] {
            let store = Chain::default();
            let above = Grounds::NONE;
            assert!(store.insert(parent.clone(), insecure(), HOUR, Above::Anchor, above, now));
            std::thread::scope(|scope| {
                let pause = pause::Pause::before_write(&store, &child);
                let writer = scope.spawn(|| {
                    let under = Above::Zone(&parent);
                    store.insert(child.clone(), insecure(), HOUR, under, Grounds::NONE, now)
                });
                pause.reached();
                if flushed {
                    store.flush(&Flush::Below(parent.clone()));
                }
                pause.release();
                assert_eq!(writer.join().unwrap(), !flushed, "{flushed}: the write");
                assert_eq!(
                    store.get(&child, now).is_some(),
                    !flushed,
                    "{flushed}: the child"
                );
                assert_eq!(
                    store.get(&parent, now).is_some(),
                    !flushed,
                    "{flushed}: the parent"
                );
            });
        }
    }

    /// An epoch read while a flush of its store runs holds nothing, so a link written from it
    /// before the flush ends is refused, even into a shard that the flush already passed (11.05
    /// task 4f). The flush pauses after its removal and before its end. With one flush, and with two
    /// at once, which leave the count even. Control: an epoch read after the flushes end stores.
    /// Break 1: read the count whatever runs, and the link of one flush is stored and survives it.
    /// Break 2: take an even count as quiet, and the link of two flushes is.
    #[test]
    fn an_epoch_read_while_a_flush_runs_holds_nothing() {
        let now = Instant::now();
        let zone = name("read.barrier.test");
        for count in [1, 2] {
            let store = Chain::default();
            let names = [name("one.barrier.test"), name("two.barrier.test")];
            std::thread::scope(|scope| {
                let mut pauses = Vec::new();
                for flushed in &names[..count] {
                    let pause = pause::Pause::after_removal(&store, flushed);
                    let below = Flush::Below(flushed.clone());
                    let store = &store;
                    scope.spawn(move || store.flush(&below));
                    pause.reached();
                    pauses.push(pause);
                }
                let epoch = store.epoch();
                assert!(!epoch.holds(), "{count}: the epoch of a flush that runs");
                let bound = ReplyBound::new(now + HOUR, &store);
                assert!(!bound.holds(), "{count}: the bound of a reply asked then");
                let fence = fence_of(&epoch);
                let grounds = Grounds {
                    fence: &fence,
                    seen: None,
                };
                let written =
                    store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now);
                assert!(!written, "{count}: the write while the flushes run");
                drop(pauses);
            });
            assert!(
                store.get(&zone, now).is_none(),
                "{count}: no link after the flushes"
            );
            let fence = fence_of(&store.epoch());
            let grounds = Grounds {
                fence: &fence,
                seen: None,
            };
            assert!(
                store.insert(zone.clone(), insecure(), HOUR, Above::Anchor, grounds, now),
                "{count}: control, a fresh epoch stores"
            );
        }
    }

    /// A flush of every store marks them all before it removes from any, so a child written into
    /// a store that the flush already passed, from a parent of a store that it has not reached yet,
    /// is refused (11.05 task 4g, CE-P-001). Store S holds the parent, and the test reads it, as a
    /// chase keeps it. `Chain::flush_all` over D and then S pauses after the removal of D. The test
    /// writes the child into D under the parent it read: refused, and no child after the flush.
    /// After the flush, the parent read before it refuses the child with no fence too, by its own
    /// epoch. Control: with the parent put back and read again, the child is stored. Break 1: end
    /// the mark of each store after its own removal, as one flush after another does, and the child
    /// is stored and survives the flush of S. Break 2: drop the check of the epoch of a parent of
    /// another store in `insert`, and the write with no fence is stored.
    #[test]
    fn a_flush_of_every_store_fences_a_parent_of_a_store_not_reached_yet() {
        let now = Instant::now();
        let parent = name("parent.cross.test");
        let child = name("child.parent.cross.test");
        let (first, second) = (Chain::default(), Chain::default());
        let put = || {
            let link = insecure();
            assert!(second.insert(
                parent.clone(),
                link,
                HOUR,
                Above::Anchor,
                Grounds::NONE,
                now
            ));
        };
        put();
        let held = second.get(&parent, now).unwrap();
        std::thread::scope(|scope| {
            let pause = pause::Pause::after_removal(&first, &parent);
            let flushing =
                scope.spawn(|| Chain::flush_all([&first, &second], &Flush::Below(parent.clone())));
            pause.reached();
            let fence = fence_of(held.epoch());
            let grounds = Grounds {
                fence: &fence,
                seen: None,
            };
            let under = Above::Held(&parent, &held);
            let written = first.insert(child.clone(), insecure(), HOUR, under, grounds, now);
            assert!(!written, "the write between the two removals");
            pause.release();
            assert_eq!(flushing.join().unwrap(), 1, "the flush removed the parent");
        });
        assert!(first.get(&child, now).is_none(), "no child after the flush");
        let under = Above::Held(&parent, &held);
        assert!(
            !first.insert(child.clone(), insecure(), HOUR, under, Grounds::NONE, now),
            "a parent of another store read before the flush, with no fence"
        );
        put();
        let held = second.get(&parent, now).unwrap();
        let fence = fence_of(held.epoch());
        let grounds = Grounds {
            fence: &fence,
            seen: None,
        };
        let under = Above::Held(&parent, &held);
        assert!(
            first.insert(child.clone(), insecure(), HOUR, under, grounds, now),
            "control: the child of a parent read after the flush"
        );
    }

    /// One step of a run of [`every_order_of_flushes_reads_and_writes_keeps_the_fence`]: a part of
    /// the start or of the end of a flush, its removal, a look of the read of the epoch, or the
    /// write.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step {
        Start(usize, usize),
        Remove(usize),
        End(usize, usize),
        Read(usize),
        Write,
    }

    /// Every order of two flushes of a store S and of the read of an epoch of S and the write of a
    /// link into another store D, fenced by that epoch, each split into the steps that the code
    /// takes one after another (11.05 task 4f, review CE-A-004): the two parts of the start of a
    /// flush (`Flushing::START`), its removal, the two parts of its end (`Flushing::END`), the two
    /// looks of the read (`Flushing::READ`) and the write. 13! / (5! 5! 3!) orders. The epoch
    /// stands for the evidence that a chase reads from S right after it, and the first flush
    /// removes that evidence. A link held at the end rests on evidence of after the removal, or was
    /// written before the first flush moved the count. A link is held where each flush ended before
    /// the read began or began after the write. After every run, a fresh epoch stores. Breaks: swap the two
    /// parts of `START`, or the two looks of `READ`, and an order holds a link from evidence of
    /// before the removal. Each break of `an_epoch_read_while_a_flush_runs_holds_nothing` fails an
    /// order too.
    #[test]
    fn every_order_of_flushes_reads_and_writes_keeps_the_fence() {
        fn orders(left: &mut [Vec<Step>], run: &mut Vec<Step>, all: &mut Vec<Vec<Step>>) {
            if left.iter().all(Vec::is_empty) {
                all.push(run.clone());
                return;
            }
            for lane in 0..left.len() {
                if left[lane].is_empty() {
                    continue;
                }
                let step = left[lane].remove(0);
                run.push(step);
                orders(left, run, all);
                run.pop();
                left[lane].insert(0, step);
            }
        }
        let flush = |at: usize| {
            vec![
                Step::Start(at, 0),
                Step::Start(at, 1),
                Step::Remove(at),
                Step::End(at, 0),
                Step::End(at, 1),
            ]
        };
        let read = vec![Step::Read(0), Step::Read(1), Step::Write];
        let mut left = vec![flush(0), flush(1), read];
        let mut all = Vec::new();
        orders(&mut left, &mut Vec::new(), &mut all);
        assert_eq!(all.len(), 72_072, "13! / (5! 5! 3!) orders");
        let now = Instant::now();
        let child = name("child.order.test");
        let reaches = [
            Flush::Below(name("order.test")),
            Flush::Below(name("other.test")),
        ];
        let (mut kept, mut refused) = (0, 0);
        for run in all {
            let (evidence, store) = (
                Chain::with_shards(1, 1 << 20),
                Chain::with_shards(1, 1 << 20),
            );
            let mut reading = Reading::default();
            for step in &run {
                match *step {
                    Step::Start(_, part) => evidence.flushing.step(Flushing::START[part]),
                    Step::Remove(at) => {
                        evidence.remove(&reaches[at]);
                    }
                    Step::End(_, part) => evidence.flushing.step(Flushing::END[part]),
                    Step::Read(look) => evidence.flushing.look(Flushing::READ[look], &mut reading),
                    Step::Write => {
                        let epoch = Epoch {
                            flushing: Arc::clone(&evidence.flushing),
                            at: reading.epoch(),
                        };
                        let fence = fence_of(&epoch);
                        let grounds = Grounds {
                            fence: &fence,
                            seen: None,
                        };
                        store.insert(child.clone(), insecure(), HOUR, Above::Anchor, grounds, now);
                    }
                }
            }
            let at = |wanted: Step| run.iter().position(|step| *step == wanted).unwrap();
            let (read, write) = (at(Step::Read(0)), at(Step::Write));
            let held = store.get(&child, now).is_some();
            // A flush begins, for a write, when it moves the count.
            let moved = Flushing::START.iter().position(|part| *part == Part::Move);
            let begun = at(Step::Start(0, moved.unwrap()));
            let fresh = at(Step::Remove(0)) < read || begun > write;
            assert!(
                !held || fresh,
                "{run:?}: a link from evidence of before the removal"
            );
            let clear = |flush| at(Step::End(flush, 1)) < read || at(Step::Start(flush, 0)) > write;
            if clear(0) && clear(1) {
                assert!(held, "{run:?}: a write that no flush overlapped");
            }
            match held {
                true => kept += 1,
                false => refused += 1,
            }
            let fence = fence_of(&evidence.epoch());
            let grounds = Grounds {
                fence: &fence,
                seen: None,
            };
            assert!(
                store.insert(child.clone(), insecure(), HOUR, Above::Anchor, grounds, now),
                "{run:?}: a fresh epoch stores after the flushes"
            );
        }
        assert!(kept > 0 && refused > 0, "{kept} kept, {refused} refused");
    }

    #[test]
    fn a_flush_removes_the_links_it_names() {
        use tadoru_core::cached::Flush;
        let now = Instant::now();
        let filled = || {
            let chain = Chain::with_shards(1, Chain::DEFAULT_BYTES);
            assert!(chain.insert(
                name("."),
                keys(".", 1, 32),
                HOUR,
                Above::Anchor,
                Grounds::NONE,
                now
            ));
            for apex in ["com", "example.com", "www.example.com"] {
                let parent = name(apex).parent().map(Name::into_owned).unwrap();
                assert!(chain.insert(
                    name(apex),
                    keys(apex, 1, 32),
                    HOUR,
                    Above::Zone(&parent),
                    Grounds::NONE,
                    now
                ));
            }
            chain
        };
        let chain = filled();
        assert_eq!(chain.len(), 4);
        // The name and the names below it, because a link below this one rests on it.
        assert_eq!(chain.flush(&Flush::Name(name("example.com"))), 2);
        assert!(chain.get(&name("example.com"), now).is_none());
        assert!(chain.get(&name("www.example.com"), now).is_none());
        assert!(
            chain.get(&name("com"), now).is_some(),
            "the zone above stays"
        );

        let chain = filled();
        assert_eq!(chain.flush(&Flush::Below(name("example.com"))), 2);
        assert!(chain.get(&name("com"), now).is_some());
        assert_eq!(chain.len(), 2);

        let chain = filled();
        assert_eq!(chain.flush(&Flush::All), 4);
        assert!(chain.is_empty());
        assert_eq!(chain.accounted_bytes(), 0, "the bytes go back");
    }

    /// A zone whose parent another route's store holds hangs under the parent's link as that
    /// store holds it, and ends no later than it. A dead or Bogus parent carries nothing.
    #[test]
    fn a_parent_held_by_another_store_bounds_its_child() {
        let now = Instant::now();
        let public = Chain::default();
        let private = Chain::new(Chain::FORWARD_BYTES);
        let short = Duration::from_secs(60);
        assert!(public.insert(
            name("."),
            keys(".", 1, 32),
            short,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let parent = public.get(&name("."), now).unwrap();
        assert!(private.insert(
            name("corp"),
            keys("corp", 1, 32),
            HOUR,
            Above::Held(&name("."), &parent),
            Grounds::NONE,
            now
        ));
        assert_eq!(
            private.get(&name("corp"), now).unwrap().expires_at(),
            now + short
        );
        assert!(
            !private.insert(
                name("lab"),
                keys("lab", 1, 32),
                HOUR,
                Above::Held(&name("."), &parent),
                Grounds::NONE,
                now + short
            ),
            "a dead parent"
        );
        assert!(public.insert(
            name("bad"),
            Link::Bogus(Fault::Signature),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let bogus = public.get(&name("bad"), now).unwrap();
        assert!(
            !private.insert(
                name("x.bad"),
                keys("x.bad", 1, 32),
                HOUR,
                Above::Held(&name("bad"), &bogus),
                Grounds::NONE,
                now
            ),
            "a Bogus parent"
        );
    }

    /// A link whose parent the store does not hold has nothing that bounds it, and a parent that is
    /// not above the zone proved nothing about it.
    #[test]
    fn a_link_with_no_live_parent_above_it_is_refused() {
        let now = Instant::now();
        let chain = Chain::default();
        assert!(!chain.insert(
            name("example.com"),
            insecure(),
            HOUR,
            Above::Zone(&name("com")),
            Grounds::NONE,
            now
        ));

        assert!(chain.insert(
            name("com"),
            keys("com", 1, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            name("example.org"),
            insecure(),
            HOUR,
            Above::Zone(&name("com")),
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            name("com"),
            insecure(),
            HOUR,
            Above::Zone(&name("com")),
            Grounds::NONE,
            now
        ));
        let later = now + HOUR;
        assert!(!chain.insert(
            name("example.com"),
            insecure(),
            HOUR,
            Above::Zone(&name("com")),
            Grounds::NONE,
            later
        ));
        assert!(chain.get(&name("example.com"), now).is_none());
    }

    /// RFC 9520 section 3.2 bounds a remembered failure to five minutes.
    #[test]
    fn a_bogus_link_lives_five_minutes_at_most() {
        let now = Instant::now();
        let chain = Chain::default();
        let bogus = Link::Bogus(Fault::DsMismatch);
        assert!(chain.insert(
            name("broken.test"),
            bogus,
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let held = chain.get(&name("broken.test"), now).unwrap();
        assert_eq!(held.expires_at(), now + Chain::MOST_FAILURE);
    }

    /// An `Inside` link names the zone that holds its name, and that zone is the parent that proved
    /// it, with keys. An anchor proves no such thing.
    #[test]
    fn an_inside_link_names_the_parent_that_proved_it() {
        let now = Instant::now();
        let chain = Chain::default();
        let inside = |apex: &str| Link::Inside { apex: name(apex) };
        let example = name("example.com");
        assert!(chain.insert(
            example.clone(),
            keys("example.com", 1, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let www = name("www.example.com");
        assert!(chain.insert(
            www.clone(),
            inside("example.com"),
            HOUR,
            Above::Zone(&example),
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            www.clone(),
            inside("com"),
            HOUR,
            Above::Zone(&example),
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            www,
            inside("example.com"),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let deeper = name("a.www.example.com");
        let under_inside = Above::Zone(&name("www.example.com"));
        assert!(
            !chain.insert(deeper, insecure(), HOUR, under_inside, Grounds::NONE, now),
            "nothing hangs under a name that is not a zone"
        );
    }

    /// The chain runs down through Secure links. Keys under an Insecure or a Bogus parent were not
    /// proved by anything, and an Insecure zone under a Bogus one would hide the failure.
    #[test]
    fn a_link_follows_only_a_parent_that_can_carry_it() {
        let now = Instant::now();
        let chain = Chain::default();
        let (open, broken) = (name("open.test"), name("broken.test"));
        assert!(chain.insert(
            open.clone(),
            insecure(),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(chain.insert(
            broken.clone(),
            Link::Bogus(Fault::DsMismatch),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));

        let signed = |apex: &str| keys(apex, 1, 32);
        let child = |apex: &str| name(apex);
        assert!(!chain.insert(
            child("a.open.test"),
            signed("a.open.test"),
            HOUR,
            Above::Zone(&open),
            Grounds::NONE,
            now
        ));
        assert!(chain.insert(
            child("b.open.test"),
            insecure(),
            HOUR,
            Above::Zone(&open),
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            child("a.broken.test"),
            insecure(),
            HOUR,
            Above::Zone(&broken),
            Grounds::NONE,
            now
        ));
        let bogus = Link::Bogus(Fault::RrsigsMissing);
        assert!(chain.insert(
            child("b.broken.test"),
            bogus,
            HOUR,
            Above::Zone(&broken),
            Grounds::NONE,
            now
        ));
    }

    /// A Secure link holds the DNSKEY set of its own apex and nothing else.
    #[test]
    fn secure_keys_are_the_dnskey_set_of_the_apex() {
        let now = Instant::now();
        let chain = Chain::default();
        assert!(!chain.insert(
            name("example.com"),
            keys("example.org", 1, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let addresses = RecordSet::new(vec![Record::new(
            name("example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        )])
        .unwrap();
        let link = Link::Secure { keys: addresses };
        assert!(!chain.insert(
            name("example.com"),
            link,
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
    }

    #[test]
    fn a_link_that_lives_no_time_is_not_stored() {
        let now = Instant::now();
        let chain = Chain::default();
        assert!(!chain.insert(
            name("."),
            keys(".", 1, 32),
            Duration::ZERO,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(chain.is_empty());
    }

    /// A new link replaces the one it follows, and the bytes follow it.
    #[test]
    fn a_new_link_replaces_the_old_one() {
        let now = Instant::now();
        let chain = Chain::with_shards(1, 0);
        assert!(chain.insert(
            name("."),
            keys(".", 4, 256),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        let large = chain.accounted_bytes();
        assert!(chain.insert(
            name("."),
            keys(".", 1, 32),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert_eq!(chain.len(), 1);
        assert_eq!(
            *chain.get(&name("."), now).unwrap().link(),
            keys(".", 1, 32)
        );
        assert!(chain.accounted_bytes() < large);
    }

    /// A DNSKEY set past the share one link may take of a shard is refused. The largest the
    /// smallest shard takes is a set of some twenty RSA keys of 4096 bits.
    #[test]
    fn a_link_past_its_share_of_a_shard_is_refused() {
        let now = Instant::now();
        let chain = Chain::with_shards(1, 0);
        assert!(chain.insert(
            name("."),
            keys(".", 20, 520),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(!chain.insert(
            name("hostile.test"),
            keys("hostile.test", 200, 520),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
    }

    /// A namespace built to fill the store does not take it past its budget.
    #[test]
    fn the_byte_budget_holds_under_a_flood() {
        let now = Instant::now();
        let chain = Chain::with_shards(2, 0);
        for n in 0..20_000 {
            let zone = format!("z{n}.attacker.test");
            chain.insert(
                name(&zone),
                keys(&zone, 1, 64),
                HOUR,
                Above::Anchor,
                Grounds::NONE,
                now,
            );
        }

        assert!(chain.accounted_bytes() <= 2 * Chain::MIN_SHARD_BYTES);
        assert!(chain.len() > 100, "the store held almost nothing");
        assert!(
            chain.len() < 20_000,
            "nothing was evicted, so the test proves nothing"
        );
    }

    /// A flood of deep zones does not take the top of the tree. Each chase that stores a link reads
    /// the link above it, so the root and `test` are used on every insert of the flood.
    #[test]
    fn the_top_of_the_tree_survives_a_flood_of_deep_zones() {
        let now = Instant::now();
        let chain = Chain::with_shards(1, 0);
        assert!(chain.insert(
            name("."),
            keys(".", 2, 256),
            HOUR,
            Above::Anchor,
            Grounds::NONE,
            now
        ));
        assert!(chain.insert(
            name("com"),
            keys("com", 1, 256),
            HOUR,
            Above::Zone(&name(".")),
            Grounds::NONE,
            now
        ));
        for _ in 0..3 {
            chain.get(&name("com"), now);
        }
        for n in 0..20_000u64 {
            let at = now + Duration::from_millis(n);
            let zone = name(&format!("z{n}.attacker.test"));
            chain.insert(
                zone,
                insecure(),
                HOUR,
                Above::Zone(&name(".")),
                Grounds::NONE,
                at,
            );
        }

        assert!(
            chain.len() < 20_000,
            "nothing was evicted, so the test proves nothing"
        );
        assert!(chain.get(&name("."), now).is_some(), "the root went");
        assert!(chain.get(&name("com"), now).is_some(), "com went");
    }

    /// The map and the sample list stay in step through removals.
    #[test]
    fn the_sample_list_and_the_map_stay_in_step() {
        let now = Instant::now();
        let chain = Chain::with_shards(1, 0);
        for n in 0..5_000 {
            let zone = format!("z{n}.attacker.test");
            chain.insert(
                name(&zone),
                keys(&zone, 1, 64),
                HOUR,
                Above::Anchor,
                Grounds::NONE,
                now,
            );
        }

        let shard = lock_read(&chain.shards[0]);
        assert_eq!(shard.sample.len(), shard.zones.len());
        for (key, held) in &shard.zones {
            assert_eq!(*shard.sample[held.slot], **key);
        }
    }

    #[test]
    fn a_small_budget_is_not_multiplied_by_the_shard_count() {
        assert_eq!(
            Chain::with_shards(64, Chain::DEFAULT_BYTES).shards.len(),
            32
        );
        assert_eq!(Chain::with_shards(32, Chain::FORWARD_BYTES).shards.len(), 4);
        assert_eq!(Chain::with_shards(32, 1).shards.len(), 1);
    }

    /// A reply to `example. DNSKEY` with one record of each TTL in `ttls`, in the answers.
    fn reply_with(ttls: &[u32]) -> Message<'static> {
        let query = Message::query(
            1,
            dns_proto::Opcode::QUERY,
            Question {
                name: name("example"),
                qtype: RecordType::DNSKEY,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.answers = ttls
            .iter()
            .map(|&ttl| {
                dns_proto::Record::new(
                    name("example"),
                    Class::IN,
                    dns_proto::Ttl::new(ttl).unwrap(),
                    dns_proto::RData::A([192, 0, 2, 1].into()),
                )
            })
            .collect();
        reply
    }

    /// A chain reply expires at its receipt plus the least TTL of the records a chase reads, and
    /// serves another chase only before that, under the same count of flushes, and while its store
    /// was not flushed since. One of TTL 0, or with no records, serves the chase that asked it
    /// alone. 11.05 task 4c.
    #[test]
    fn a_chain_reply_serves_another_chase_within_its_ttl_and_its_flushes() {
        let flushes = tadoru_core::Flushes::default();
        let before = flushes.seen();
        flushes.moved();
        let after = flushes.seen();
        let received = Instant::now();
        let second = Duration::from_secs(1);
        let chain = Chain::default();

        let reply = ChainReply::new(
            reply_with(&[300, 60]),
            received,
            Some(before),
            chain.epoch(),
        );
        assert_eq!(reply.expires_at(), received + Duration::from_secs(60));
        assert!(reply.for_chase(Some(before), received).is_some());
        assert!(
            reply
                .for_chase(Some(before), received + 59 * second)
                .is_some()
        );
        assert!(
            reply
                .for_chase(Some(before), received + 60 * second)
                .is_none(),
            "past its least TTL"
        );
        assert!(
            reply.for_chase(Some(after), received).is_none(),
            "a flush between the starts"
        );
        assert!(reply.for_chase(None, received).is_none(), "no count");

        // A flush of the store since the leader began to ask: Stale, though the TTL and the count of
        // the server hold.
        let fenced = ChainReply::new(reply_with(&[300]), received, Some(before), chain.epoch());
        assert!(fenced.for_chase(Some(before), received).is_some());
        chain.flush(&tadoru_core::cached::Flush::Below(name("other")));
        assert!(
            fenced.for_chase(Some(before), received).is_none(),
            "a flush of the store"
        );
        assert!(reply.for_chase(Some(before), received).is_none());
        let fresh = ChainReply::new(reply_with(&[300]), received, Some(before), chain.epoch());
        assert!(
            fresh.for_chase(Some(before), received).is_some(),
            "after the flush"
        );

        // A record that no chase reads, an NS set in the authority section, does not shorten it.
        let mut padded = reply_with(&[300]);
        padded.authorities.push(Record::new(
            name("example"),
            Class::IN,
            Ttl::new(1).unwrap(),
            RData::Ns(name("ns.example")),
        ));
        let padded = ChainReply::new(padded, received, None, chain.epoch());
        assert_eq!(padded.expires_at(), received + Duration::from_secs(300));

        let uncounted = ChainReply::new(reply_with(&[60]), received, None, chain.epoch());
        assert!(uncounted.for_chase(None, received).is_some());
        assert!(uncounted.for_chase(Some(before), received).is_none());

        for ttls in [&[0, 300][..], &[]] {
            let spent = ChainReply::new(reply_with(ttls), received, Some(before), chain.epoch());
            assert_eq!(spent.expires_at(), received, "{ttls:?}");
            assert!(
                spent.for_chase(Some(before), received).is_none(),
                "{ttls:?}"
            );
            assert_eq!(spent.message().answers.len(), ttls.len());
        }
    }

    /// The budget of kept replies holds at its exact edge: a reserve of what is left passes, one byte
    /// more does not, and a charge goes back when it drops. 11.05 task 4d.
    #[test]
    fn the_budget_of_kept_replies_holds_at_its_edge() {
        let kept = Arc::new(KeptBytes::new(1000));
        let most = kept.reserve(1000).expect("all of it fits");
        assert_eq!(kept.used(), 1000);
        assert!(kept.reserve(1).is_none(), "nothing is left");
        drop(most);
        assert_eq!(kept.used(), 0);
        let part = kept.reserve(600).expect("part of it");
        assert!(kept.reserve(401).is_none(), "one byte more than is left");
        let rest = kept.reserve(400).expect("the rest");
        assert_eq!(kept.used(), 1000);
        assert!(kept.reserve(usize::MAX).is_none(), "a sum that overflows");
        drop((part, rest));
        assert_eq!(kept.used(), 0);
    }

    /// Eight threads that reserve at once never pass the budget together, and every charge goes
    /// back. 11.05 task 4d.
    #[test]
    fn reserves_at_once_never_pass_the_budget() {
        let kept = Arc::new(KeptBytes::new(10_000));
        // Each thread holds its charges until all have reserved, so none goes back early.
        let all = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (kept, all) = (Arc::clone(&kept), Arc::clone(&all));
                std::thread::spawn(move || {
                    let mut held = Vec::new();
                    for _ in 0..1000 {
                        if let Some(charge) = kept.reserve(7) {
                            assert!(kept.used() <= 10_000);
                            held.push(charge);
                        }
                    }
                    all.wait();
                    held.len()
                })
            })
            .collect();
        let granted: usize = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum();
        assert_eq!(granted, 10_000 / 7, "every byte that fits, and no more");
        assert_eq!(kept.used(), 0, "each charge went back with its thread");
    }

    /// A kept reply is charged at least what it holds, its OPT record and its additional section
    /// dropped, and the charge goes back when the last holder drops it, not before. A reply with a
    /// large option of EDNS is charged as one without it. A large record is charged at least its
    /// length on the wire. Past the budget, a reply is not charged, and its flight is not kept.
    /// 11.05 task 4d.
    #[test]
    fn a_kept_reply_is_charged_what_it_holds_until_its_last_holder_drops_it() {
        let kept = Arc::new(KeptBytes::new(64 * 1024));
        let chain = Chain::default().with_kept(Arc::clone(&kept));
        let received = Instant::now();

        let plain =
            ChainReply::new(reply_with(&[300]), received, None, chain.epoch()).charged(&chain);
        let plain_bytes = kept.used();
        assert!(plain.kept() && plain_bytes > 0);
        drop(plain);
        assert_eq!(kept.used(), 0);

        let mut padded = reply_with(&[300]);
        padded.edns = Some(
            dns_proto::Edns::new(1232).with_extended_errors(&[dns_proto::ExtendedError::new(
                dns_proto::InfoCode::OTHER_ERROR,
            )
            .with_text("x".repeat(30_000))]),
        );
        padded.additionals = reply_with(&[300; 50]).answers;
        let padded = ChainReply::new(padded, received, None, chain.epoch());
        assert!(padded.message().edns.is_none() && padded.message().additionals.is_empty());
        let padded = padded.charged(&chain);
        assert_eq!(
            kept.used(),
            plain_bytes,
            "the option and the additionals are gone"
        );
        drop(padded);

        let mut long = reply_with(&[]);
        let strings: Vec<u8> = (0..40)
            .flat_map(|_| std::iter::once(255u8).chain(std::iter::repeat_n(b'a', 255)))
            .collect();
        let text = Record::new(
            name("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Txt(dns_proto::TxtData::new(&strings).unwrap()),
        )
        .into_owned();
        let wire = text.wire_len();
        long.answers.push(text);
        let long = Arc::new(ChainReply::new(long, received, None, chain.epoch()).charged(&chain));
        assert!(long.kept());
        assert!(kept.used() >= wire, "{} below {wire}", kept.used());
        let holder = Arc::clone(&long);
        drop(long);
        assert!(kept.used() >= wire, "a holder still has it");
        drop(holder);
        assert_eq!(kept.used(), 0);

        let tight = Arc::new(KeptBytes::new(plain_bytes - 1));
        let small = Chain::default().with_kept(tight);
        let refused =
            ChainReply::new(reply_with(&[300]), received, None, small.epoch()).charged(&small);
        assert!(!refused.kept(), "past the budget");
    }

    /// A vector with much room to spare is charged its room, rounded as the allocator rounds it,
    /// up to and past the size where a block is mapped on its own (11.05 task 4d, CR-C-003). Each
    /// reply holds one record in a vector of a capacity near that size.
    #[test]
    fn a_sparse_vector_is_charged_its_room() {
        let record = size_of::<Record<'static>>();
        for capacity in [
            1,
            100,
            128 * 1024 / record - 1,
            128 * 1024 / record + 1,
            4096,
        ] {
            let kept = Arc::new(KeptBytes::new(usize::MAX));
            let chain = Chain::default().with_kept(Arc::clone(&kept));
            let mut sparse = reply_with(&[]);
            let mut answers = Vec::with_capacity(capacity);
            answers.extend(reply_with(&[300]).answers);
            sparse.answers = answers;
            let room = sparse.answers.capacity() * record;
            let reply =
                ChainReply::new(sparse, Instant::now(), None, chain.epoch()).charged(&chain);
            assert!(reply.kept());
            assert!(
                kept.used() >= dns_proto::heap_block(room),
                "capacity {capacity}: {} below {}",
                kept.used(),
                dns_proto::heap_block(room)
            );
        }
    }

    /// The flights of one store stay inside their 256 while their replies are kept open: a join of
    /// an open question waits and reads it at once, a new question is refused, and the slots come
    /// back as the open flights drop. 11.05 task 4d.
    #[tokio::test]
    async fn open_flights_stay_inside_the_bound_of_a_store() {
        let chain = Chain::default().with_kept(Arc::new(KeptBytes::new(usize::MAX)));
        let question = |index: usize| Question {
            name: name(&format!("z{index}.example")),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        };
        let mut open = Vec::new();
        for index in 0..Chain::FLIGHTS {
            let Joined::Leader(leader) = chain.ask(&question(index)) else {
                panic!("question {index} leads");
            };
            let reply = ChainReply::new(reply_with(&[300]), Instant::now(), None, chain.epoch())
                .charged(&chain);
            open.push(leader.answer(Some(Arc::new(reply))));
        }
        let Joined::Waiter(mut waiting) = chain.ask(&question(7)) else {
            panic!("an open question waits");
        };
        assert!(matches!(waiting.recv().await, Some(Some(_))));
        assert!(matches!(
            chain.ask(&question(Chain::FLIGHTS)),
            Joined::Refused
        ));
        open.truncate(Chain::FLIGHTS - 1);
        assert!(matches!(
            chain.ask(&question(Chain::FLIGHTS)),
            Joined::Leader(_)
        ));
        drop(open);
        assert!(matches!(chain.ask(&question(0)), Joined::Leader(_)));
    }

    /// One question in flight per chain question: the second answer that needs the same keys waits
    /// for the first one's reply, and a question for another type or zone is its own flight.
    #[tokio::test]
    async fn a_chain_question_is_asked_once() {
        let chain = Chain::default();
        let question = |apex: &str, qtype| Question {
            name: name(apex),
            qtype,
            qclass: Class::IN,
        };
        let dnskey = question("example.com", RecordType::DNSKEY);
        let Joined::Leader(leader) = chain.ask(&dnskey) else {
            panic!("the first asks");
        };
        let Joined::Waiter(mut waiting) = chain.ask(&dnskey) else {
            panic!("the second waits");
        };
        assert!(matches!(
            chain.ask(&question("example.com", RecordType::DS)),
            Joined::Leader(_)
        ));
        assert!(matches!(
            chain.ask(&question("example.org", RecordType::DNSKEY)),
            Joined::Leader(_)
        ));

        leader.finish(None);
        assert!(
            matches!(waiting.recv().await, Some(None)),
            "the waiter hears the reply"
        );
        assert!(
            matches!(chain.ask(&dnskey), Joined::Leader(_)),
            "a finished question is gone"
        );
    }
}
