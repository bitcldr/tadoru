//! One upstream query for one question, however many clients are asking.
//!
//! A cache turns a repeated question into a cheap answer, but only after the
//! first one comes back. In the window before that a cache is no help at all:
//! fifty clients asking for the same name in the same thirty milliseconds
//! produce fifty misses and fifty upstream queries. That window is exactly when
//! it matters, because an entry expiring at a busy moment brings every client
//! that relied on it at once. The pattern has a name for that reason: the
//! thundering herd.
//!
//! The bound matters as much as the saving. State that grows with the number of
//! waiting clients is a way for a client to make this server allocate, so what
//! grows here is the number of distinct questions, and reaching the limit is an
//! answer rather than a wait.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use metrics::{counter, gauge};
use tokio::sync::watch;

use crate::request::Request;
use crate::telemetry;

/// What joining a question got you.
pub enum Joined<T> {
    /// Nobody was asking, so you are the one who asks. Hold this until the
    /// answer is ready, then hand it over with [`Leader::finish`].
    Leader(Leader<T>),
    /// Somebody is already asking. Wait on this.
    Waiter(Waiting<T>),
    /// Too many distinct questions are in flight. The client is told SERVFAIL
    /// rather than queued behind a limit it cannot see.
    Refused,
}

/// What joining a question gives a caller that had to be admitted to lead it.
///
/// The same three outcomes as [`Joined`], with the permit carried by the leader alone. A pair of a
/// [`Joined`] and an optional permit let a leader come back without one. Found by review.
pub enum Admitted<T, P> {
    /// Nobody was asking, and the admission let this caller lead, with its permit.
    Leader(Leader<T>, P),
    /// Somebody is already asking. Wait on this.
    Waiter(Waiting<T>),
    /// Too many distinct questions are in flight.
    Refused,
}

/// The questions with a query already in flight, and who is waiting for each.
///
/// One channel per question rather than a list of channels per waiter. A list
/// allocates per waiter, which is the thing the bound exists to prevent; one
/// channel allocates per question, and a waiter costs a receiver.
///
/// Every miss of the cache joins here, so the questions are split into shards by the hash of the
/// name, as the answer cache is: a cold cache or a flood of random names joins many shards, not
/// one lock. A join takes one shard and never two. The bound is one count over all the shards,
/// so it holds `limit` questions however they spread, and a flight of one slot stays one.
#[derive(Debug)]
pub struct InFlight<T> {
    asking: Box<[Mutex<Questions<T>>]>,
    /// The hash of a name that picks its shard, seeded for each flight, so nobody outside can aim
    /// names at one shard. A hasher of its own, apart from the one of each map.
    hasher: RandomState,
    /// The questions in flight over all the shards. A new leader takes a place under the lock of
    /// its shard, before it opens its slot, and gives it back when its slot closes.
    open: AtomicUsize,
    limit: usize,
    /// Whether this one feeds the coalescing metrics. The pipeline's does. Root priming has one of
    /// its own with one slot, and its question would count in the gauge of the pipeline's.
    counted: bool,
    /// The questions open over every flight that is counted, which the gauge reads
    /// ([`COUNTED_OPEN`] outside a test).
    total: &'static AtomicUsize,
    #[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
    after_send: AfterSend,
    /// What a test runs in the end of a question, after its shard and its place are let go.
    #[cfg(test)]
    after_forget: AfterSend,
    /// Every join, the leaders' included, so a test can count how often a caller joined.
    #[cfg(test)]
    joins: std::sync::atomic::AtomicUsize,
}

/// One question in flight: the channel its answer goes out on, and the count of who took it.
///
/// A watch channel and not a broadcast one. A broadcast receiver hears only what is sent after it
/// subscribed, so a waiter that joined after the leader sent and before it left heard the channel
/// close, and its client got SERVFAIL. A query with DO or CD and no validator reads no cache, so
/// nothing saved it. A watch channel keeps the value it was sent, so a waiter that joins at any
/// moment before the leader leaves reads the answer, and the send is one step with nothing to
/// order around it.
#[derive(Debug)]
struct Asking<T> {
    /// `None` until the leader answers, and the answer after that, for as long as a leader or a
    /// waiter holds the channel.
    answer: watch::Sender<Option<T>>,
    tally: Arc<Tally>,
}

impl<T> Asking<T> {
    fn new(counted: bool) -> Self {
        let (answer, _) = watch::channel(None);
        Self {
            answer,
            tally: Arc::new(Tally {
                counted,
                answered: AtomicBool::new(false),
                waited: AtomicBool::new(false),
                read: AtomicBool::new(false),
            }),
        }
    }

    /// The same question, for the leader to send on. The map keeps the other.
    fn share(&self) -> Self {
        Self {
            answer: self.answer.clone(),
            tally: Arc::clone(&self.tally),
        }
    }

    fn waiting(&self) -> Waiting<T> {
        Waiting {
            answer: self.answer.subscribe(),
            tally: Arc::clone(&self.tally),
            read: false,
        }
    }
}

/// Which clients read the answer of one question, counted when the last holder of the question lets
/// go.
///
/// Only a client counts. A read by the server's own lookup, or by a prefetch that nobody waits on,
/// is no client's answer. An answer counts as handed out each time a client reads it, and as
/// abandoned where a client waited for it and no client read it. A count at the send missed a
/// waiter that joined after the send, and counted it abandoned.
#[derive(Debug)]
struct Tally {
    counted: bool,
    /// The leader sent an answer. Not set for a leader that went away without one.
    answered: AtomicBool,
    /// A client waited on the flight.
    waited: AtomicBool,
    /// A client read the answer.
    read: AtomicBool,
}

impl Tally {
    fn read(&self) {
        self.read.store(true, Ordering::Relaxed);
        if self.counted {
            // The number that coalescing exists to produce: how many clients one upstream query
            // answered.
            counter!(telemetry::COALESCED_SENT).increment(1);
        }
    }
}

impl Drop for Tally {
    fn drop(&mut self) {
        // Every client that waited left before the answer arrived. Not a failure: the cache is
        // already written, so the query still paid for itself. A climbing count here means
        // resolution is slower than the clients' patience, which is visible no other way.
        if self.counted
            && *self.answered.get_mut()
            && *self.waited.get_mut()
            && !*self.read.get_mut()
        {
            counter!(telemetry::ABANDONED).increment(1);
        }
    }
}

/// What a waiter holds: the channel of one question in flight.
///
/// It reads the answer whether the leader sends it after this joined or had sent it before.
pub struct Waiting<T> {
    answer: watch::Receiver<Option<T>>,
    tally: Arc<Tally>,
    /// This waiter counted its read already, so a second read does not count again.
    read: bool,
}

impl<T: Clone> Waiting<T> {
    /// The answer, once the leader sends it, or at once where it already has. `None` where the
    /// leader went away without one, which a panic in its task does. A read here counts nothing:
    /// it is for a reader that is not a client.
    pub async fn recv(&mut self) -> Option<T> {
        let found = self.answer.wait_for(Option::is_some).await.ok()?;
        (*found).clone()
    }

    /// The same, for a client that waits on the answer. The coalescing counters count these reads
    /// alone. A client that starts to wait here and goes away before the answer counts as waiting.
    pub async fn recv_for_client(&mut self) -> Option<T> {
        self.tally.waited.store(true, Ordering::Relaxed);
        let answer = self.recv().await;
        if answer.is_some() && !self.read {
            self.read = true;
            self.tally.read();
        }
        answer
    }
}

impl<T> Waiting<T> {
    /// Wait until the leader has left the flight.
    ///
    /// The answer stays on the flight until then. A waiter that read an answer only the leader
    /// can use, such as a failure of the leader's own deadline, waits here before it joins again.
    /// It otherwise joined the same flight and read the same answer at once, again and again.
    pub async fn ended(&mut self) {
        while self.answer.changed().await.is_ok() {}
    }
}

/// The questions of one shard. The map owns its keys, and a join looks up with the request of its
/// caller, which can borrow ([`find`]).
type Questions<T> = HashMap<Request<'static>, Asking<T>>;

/// The question of `request` in `asking`. The map owns its keys and `request` can borrow, so the
/// map is read here as a map of keys of the shorter life: a map is covariant in its key, so the
/// owned keys read as borrowed ones and the borrowed key finds them, with no copy of the request.
fn find<'k, T>(
    asking: &'k HashMap<Request<'k>, Asking<T>>,
    request: &Request<'k>,
) -> Option<&'k Asking<T>> {
    asking.get(request)
}

/// A place in the bound of a flight, taken for a leader before its slot opens. It goes back when
/// it drops, so an admission that refuses or panics leaves the count as it was, unless the slot
/// opened and [`Place::keep`] gave it to the slot, which gives it back in [`InFlight::forget`].
struct Place<'a> {
    open: Option<&'a AtomicUsize>,
}

impl<'a> Place<'a> {
    /// A place where one is free, so the count never passes `limit`.
    fn take(open: &'a AtomicUsize, limit: usize) -> Option<Self> {
        open.try_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
            (taken < limit).then_some(taken + 1)
        })
        .ok()?;
        Some(Self { open: Some(open) })
    }

    /// The slot opened and holds the place now.
    fn keep(mut self) {
        self.open = None;
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        if let Some(open) = self.open {
            open.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// The questions open over every flight that is counted, in this process. The gauge is set from it
/// after each change, never stepped: a step taken before the recorder of the server is installed
/// goes to no recorder, and the step back after it would leave the gauge at -1 for good. A reload
/// can leave an old flight to drain beside the new one, and the gauge holds both.
static COUNTED_OPEN: AtomicUsize = AtomicUsize::new(0);

/// The shard count of a flight where the machine cannot say how many cores it has.
const FALLBACK_SHARDS: usize = 8;

/// The shard count of a flight, picked as the answer cache picks its own: one shard for each core,
/// a power of two, and [`FALLBACK_SHARDS`] where the machine cannot say.
fn shard_count() -> usize {
    std::thread::available_parallelism()
        .map_or(FALLBACK_SHARDS, std::num::NonZeroUsize::get)
        .next_power_of_two()
}

fn locked<V>(mutex: &Mutex<V>) -> MutexGuard<'_, V> {
    match mutex.lock() {
        Ok(guard) => guard,
        // A panic while holding this lock leaves the map intact: it is a map of questions being
        // asked, and carrying on with what is there is better than refusing every query from now
        // on.
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl<T> InFlight<T> {
    /// How many distinct questions may be in flight at once.
    ///
    /// Each costs a map entry, a channel and a task, so this is a memory bound
    /// in the same spirit as the cache's. A thousand is far more than a home
    /// network asks at once and small enough that the state is nothing.
    pub const DEFAULT_LIMIT: usize = 1024;

    pub fn new(limit: usize) -> Self {
        Self::sharded(limit, shard_count())
    }

    /// The same, over `shards` shards, a power of two at the least one.
    fn sharded(limit: usize, shards: usize) -> Self {
        Self::counting_into(limit, shards, &COUNTED_OPEN)
    }

    /// The same, counting its open questions into `total`, which a test gives a flight of its own.
    fn counting_into(limit: usize, shards: usize, total: &'static AtomicUsize) -> Self {
        Self {
            asking: (0..shards.max(1).next_power_of_two())
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
            hasher: RandomState::new(),
            open: AtomicUsize::new(0),
            limit,
            counted: true,
            total,
            #[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
            after_send: AfterSend(Mutex::new(None)),
            #[cfg(test)]
            after_forget: AfterSend(Mutex::new(None)),
            #[cfg(test)]
            joins: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The same, feeding no metric. For a flight whose numbers would mix with the pipeline's.
    pub(crate) fn quiet(limit: usize) -> Self {
        Self {
            counted: false,
            ..Self::new(limit)
        }
    }

    /// The shard of the questions of `request`'s name. The count is a power of two, so the mask
    /// is the modulo.
    fn shard(&self, request: &Request<'_>) -> MutexGuard<'_, Questions<T>> {
        let hash = self.hasher.hash_one(&request.question.name);
        let at = usize::try_from(hash).unwrap_or(0) & (self.asking.len() - 1);
        locked(&self.asking[at])
    }

    fn forget(&self, key: &Request<'static>) {
        let gone = {
            let mut asking = self.shard(key);
            let gone = asking.remove(key);
            // The place goes back under the lock, so a caller that finds the slot gone also finds
            // its place free. Given back after the lock, a flight of one slot refused the next
            // leader of the same question in that moment. Found by review.
            if gone.is_some() {
                self.open.fetch_sub(1, Ordering::AcqRel);
            }
            gone
        };
        #[cfg(test)]
        self.after_forget.run();
        if gone.is_some() {
            self.count_open(false);
        }
        // Outside the lock, so the end of a question frees nothing while every other join waits.
        drop(gone);
    }

    /// Count a question opened or closed in the questions of every counted flight, and set the
    /// gauge to the count.
    fn count_open(&self, opened: bool) {
        if !self.counted {
            return;
        }
        // Each close follows the open of the same question, so the count never goes below zero.
        let total = if opened {
            self.total.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.total.fetch_sub(1, Ordering::AcqRel).saturating_sub(1)
        };
        // Two changes can set the gauge in the other order than they counted, and the last set
        // would then stay wrong while nothing moves, so an idle server read 1 with nothing in
        // flight. So the count is read again after each set, and set again until the two agree:
        // the last caller to set leaves the count as it is.
        let mut seen = total;
        loop {
            #[allow(clippy::cast_precision_loss)]
            gauge!(telemetry::INFLIGHT).set(seen as f64);
            let now = self.total.load(Ordering::Acquire);
            if now == seen {
                break;
            }
            seen = now;
        }
    }

    /// How many questions are in flight, over all the shards.
    pub fn len(&self) -> usize {
        self.open.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: Clone> InFlight<T> {
    /// Ask to be the one who queries, or to wait for whoever is.
    ///
    /// One locked operation decides, which is what makes the race safe: there
    /// is no gap between looking and inserting, so two callers cannot both
    /// believe they lead. The lock is not held across anything that waits.
    pub fn join(self: &Arc<Self>, request: &Request<'_>) -> Joined<T> {
        match self.join_admitted(request, || Ok::<(), ()>(())) {
            Ok(Admitted::Leader(leader, ())) => Joined::Leader(leader),
            Ok(Admitted::Waiter(waiting)) => Joined::Waiter(waiting),
            Ok(Admitted::Refused) | Err(()) => Joined::Refused,
        }
    }

    /// The same, asking `admit` before this caller becomes a leader, under the same lock.
    ///
    /// `admit` runs only where a new slot would open, which is the one caller that costs a
    /// resolution. Its permit comes back beside the leader, for the caller to hold while it asks.
    /// Where it refuses, no slot opens, and its reason comes back instead. A check before the
    /// join let a caller denied its permit open a slot anyway, and then every waiter behind it
    /// waited on a leader that was never going to ask.
    ///
    /// The request can borrow, as the question of a packet does: a lookup that finds nothing
    /// copies nothing, and only a new leader copies the request, for its slot.
    pub fn join_admitted<P, E>(
        self: &Arc<Self>,
        request: &Request<'_>,
        admit: impl FnOnce() -> Result<P, E>,
    ) -> Result<Admitted<T, P>, E> {
        let mut asking = self.shard(request);
        #[cfg(test)]
        self.joins.fetch_add(1, Ordering::Relaxed);

        // No copy on this path. A waiter is the common case under load, and
        // the bound counts questions rather than clients precisely so that a
        // client costs nothing that grows. A subscription is a count and a
        // version; the answer, sent or not, is not copied here.
        if let Some(question) = find(&asking, request) {
            if self.counted {
                counter!(telemetry::COALESCED).increment(1);
            }
            return Ok(Admitted::Waiter(question.waiting()));
        }

        let Some(place) = Place::take(&self.open, self.limit) else {
            if self.counted {
                counter!(telemetry::INFLIGHT_REFUSED).increment(1);
            }
            return Ok(Admitted::Refused);
        };
        // A refusal opens no slot, and its place goes back with the drop of `place`.
        let permit = admit()?;
        place.keep();

        // Only the leader's key is kept, because only the leader's key goes
        // in the map.
        let key = request.clone().into_owned();
        let question = Asking::new(self.counted);
        asking.insert(key.clone(), question.share());
        self.count_open(true);

        Ok(Admitted::Leader(
            Leader {
                flight: Arc::clone(self),
                key,
                asking: question,
            },
            permit,
        ))
    }
}

/// The caller that asks upstream, and hands the answer to everybody waiting.
///
/// Dropping one removes the question from the map, so a leader that panics or
/// is cancelled does not leave a question nobody will ever answer. That is the
/// only way the entry is removed: a waiter never removes it.
pub struct Leader<T> {
    flight: Arc<InFlight<T>>,
    key: Request<'static>,
    asking: Asking<T>,
}

impl<T> Leader<T> {
    /// A receiver for the leader's own use.
    ///
    /// The leader waits on the same channel as everybody else, because the
    /// query runs in a task of its own. A leader that ran the query inline
    /// would let one client's disconnection cancel a query several others are
    /// waiting for.
    pub fn subscribe(&self) -> Waiting<T> {
        self.asking.waiting()
    }

    /// Hand the answer over and stop leading.
    ///
    /// The caller must have written the cache **before** calling this, so a query that arrives
    /// after the question is forgotten finds the answer there rather than asking again. The answer
    /// stays on the channel until the question is forgotten and its last waiter has read it or
    /// gone, so a waiter that joins after the send reads it as well.
    pub fn finish(self, answer: T) {
        self.asking.tally.answered.store(true, Ordering::Relaxed);
        self.asking.answer.send_modify(|slot| *slot = Some(answer));
        #[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
        self.flight.after_send.run();
        // `self` is dropped here, which forgets the question.
    }

    /// Hand the answer over and keep leading. The question stays in flight with its answer, so a
    /// caller that joins later is a waiter that reads the answer at once, until the [`Answered`] is
    /// dropped, which forgets the question as the drop of a leader does. For an answer that stays
    /// good for as long as its leader holds it: the reply to a chain question, which the chase that
    /// asked keeps until it ends. The answer cache finishes instead.
    ///
    /// The flight keeps its place in the bound of [`InFlight`] until then, so the bound still holds
    /// the questions open at once.
    pub fn answer(self, answer: T) -> Answered<T> {
        self.asking.tally.answered.store(true, Ordering::Relaxed);
        self.asking.answer.send_modify(|slot| *slot = Some(answer));
        Answered { _leader: self }
    }
}

/// A question whose leader answered and keeps it open ([`Leader::answer`]). Dropping it forgets the
/// question.
#[must_use = "dropping it forgets the question"]
pub struct Answered<T> {
    _leader: Leader<T>,
}

impl<T> Drop for Leader<T> {
    fn drop(&mut self) {
        self.flight.forget(&self.key);
    }
}

/// What a test runs inside the next leader's finish, after the send and before the leader leaves.
#[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
struct AfterSend(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
impl AfterSend {
    fn run(&self) {
        let hook = locked(&self.0).take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
impl std::fmt::Debug for AfterSend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AfterSend")
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-flight")))]
impl<T> InFlight<T> {
    /// Run `hook` once, in the next leader's finish, after its answer went out and before it
    /// leaves. A test joins there, which no ordering of tasks can arrange. Only in tests, and with
    /// the `test-flight` feature in a build with debug assertions, for the tests of the pipeline.
    pub fn after_send(&self, hook: impl FnOnce() + Send + 'static) {
        *locked(&self.after_send.0) = Some(Box::new(hook));
    }
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-flight"))]
impl<T> InFlight<T> {
    #[allow(dead_code)]
    fn after_send(&self) {}
}

#[cfg(test)]
impl<T> InFlight<T> {
    /// How many joins there were, the leaders' included.
    pub(crate) fn joins(&self) -> usize {
        self.joins.load(Ordering::Relaxed)
    }

    /// Run `hook` once, in the next end of a question, after its shard and its place are let go.
    fn after_forget(&self, hook: impl FnOnce() + Send + 'static) {
        *locked(&self.after_forget.0) = Some(Box::new(hook));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, Question, RecordType};
    use std::time::Duration;

    fn request(label: &str) -> Request<'static> {
        let mut wire = vec![u8::try_from(label.len()).unwrap()];
        wire.extend_from_slice(label.as_bytes());
        wire.extend_from_slice(b"\x07example\x03com\x00");
        Request::new(Question {
            name: Name::parse(&wire, 0).unwrap().0.into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
    }

    fn flight() -> Arc<InFlight<u32>> {
        Arc::new(InFlight::new(InFlight::<u32>::DEFAULT_LIMIT))
    }

    /// An answered question stays open: a later caller waits and reads the answer at once, and
    /// once the answer is let go, the next caller leads. Control: a finished question is gone at
    /// once. Break: forget the question in `answer`, and the later caller leads.
    #[tokio::test]
    async fn an_answered_question_stays_open_until_it_is_let_go() {
        let flight = flight();
        let asked = request("www");
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("the first leads");
        };
        let open = leader.answer(7);
        let Joined::Waiter(mut waiting) = flight.join(&asked) else {
            panic!("a later caller waits");
        };
        assert_eq!(
            waiting.recv().await,
            Some(7),
            "and reads the answer at once"
        );
        drop(open);
        assert!(matches!(flight.join(&asked), Joined::Leader(_)));
        assert_eq!(waiting.recv().await, Some(7), "a waiter keeps what it read");

        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("the next leads");
        };
        leader.finish(8);
        assert!(matches!(flight.join(&asked), Joined::Leader(_)));
    }

    /// An answered question keeps its place in the bound until it is let go. With room for one, a
    /// second question is refused while the first is open, and leads after.
    #[test]
    fn an_answered_question_keeps_its_place() {
        let flight: Arc<InFlight<u32>> = Arc::new(InFlight::new(1));
        let Joined::Leader(leader) = flight.join(&request("www")) else {
            panic!("the first leads");
        };
        let open = leader.answer(1);
        assert!(matches!(flight.join(&request("mail")), Joined::Refused));
        assert!(matches!(flight.join(&request("www")), Joined::Waiter(_)));
        drop(open);
        assert!(flight.is_empty());
        assert!(matches!(flight.join(&request("mail")), Joined::Leader(_)));
    }

    /// A caller its admission refuses opens no slot, so the next caller leads rather than waits
    /// on a leader that never asks. A waiter is never asked for a permit.
    #[test]
    fn a_denied_leader_opens_no_slot() {
        let flight = flight();
        let asked = request("www");

        let denied = flight.join_admitted(&asked, || Err::<(), &str>("over"));
        assert_eq!(denied.err(), Some("over"));

        let Ok(Admitted::Leader(_leader, 7)) = flight.join_admitted(&asked, || Ok::<u8, ()>(7))
        else {
            panic!("the next caller leads, with its permit");
        };
        let joined = flight.join_admitted(&asked, || -> Result<u8, ()> {
            panic!("a waiter is never asked for a permit")
        });
        assert!(matches!(joined, Ok(Admitted::Waiter(_))));
    }

    #[test]
    fn the_first_caller_leads_and_the_next_waits() {
        let flight = flight();
        let asked = request("www");

        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("the first caller must lead");
        };
        let Joined::Waiter(_) = flight.join(&asked) else {
            panic!("the second caller must wait");
        };
        assert_eq!(flight.len(), 1, "one question, one entry");
        drop(leader);
    }

    /// Two different questions are two queries. Without this, a bug that
    /// coalesces everything into one answer passes every other test here.
    #[test]
    fn different_questions_do_not_join() {
        let flight = flight();
        let Joined::Leader(one) = flight.join(&request("www")) else {
            panic!("the first must lead");
        };
        let Joined::Leader(two) = flight.join(&request("mail")) else {
            panic!("a different question must lead as well");
        };
        assert_eq!(flight.len(), 2);
        drop((one, two));
    }

    /// The flags that change an answer are part of what makes a question the
    /// same question. A query that wants DNSSEC records must not be answered
    /// by one that did not ask for them.
    #[test]
    fn the_dnssec_flags_separate_two_questions() {
        let flight = flight();
        let plain = request("www");
        let mut signed = plain.clone();
        signed.dnssec_ok = true;
        let mut unchecked = plain.clone();
        unchecked.checking_disabled = true;

        let Joined::Leader(a) = flight.join(&plain) else {
            panic!("lead");
        };
        let Joined::Leader(b) = flight.join(&signed) else {
            panic!("a DO query is its own question");
        };
        let Joined::Leader(c) = flight.join(&unchecked) else {
            panic!("a CD query is its own question");
        };
        assert_eq!(flight.len(), 3);
        drop((a, b, c));
    }

    /// RFC 4343: the name is compared without regard to case, so two spellings
    /// of one name are one question.
    #[test]
    fn case_does_not_make_a_second_question() {
        let flight = flight();
        let Joined::Leader(leader) = flight.join(&request("www")) else {
            panic!("lead");
        };
        let Joined::Waiter(_) = flight.join(&request("WWW")) else {
            panic!("case made a second question");
        };
        drop(leader);
    }

    /// The bound is a memory bound: state grows with the number of questions,
    /// and past the limit a new one is refused rather than queued.
    #[test]
    fn the_bound_refuses_rather_than_queues() {
        let flight = Arc::new(InFlight::<u32>::new(2));
        let Joined::Leader(one) = flight.join(&request("one")) else {
            panic!("lead");
        };
        let Joined::Leader(two) = flight.join(&request("two")) else {
            panic!("lead");
        };
        assert!(matches!(flight.join(&request("three")), Joined::Refused));

        // A question already in flight still joins, because it costs nothing
        // new. Turning waiters away at the bound would punish the clients the
        // feature exists to help.
        assert!(matches!(flight.join(&request("one")), Joined::Waiter(_)));

        drop(one);
        assert!(matches!(flight.join(&request("three")), Joined::Leader(_)));
        drop(two);
    }

    /// `count` requests of random labels, from a fixed xorshift seed, so each run asks the same.
    fn random_requests(count: usize) -> Vec<Request<'static>> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..count)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                request(&format!("r{state:016x}"))
            })
            .collect()
    }

    /// The questions of each shard.
    fn sizes(flight: &InFlight<u32>) -> Vec<usize> {
        flight
            .asking
            .iter()
            .map(|shard| locked(shard).len())
            .collect()
    }

    /// A flood of random names over two shards keeps the one bound of the flight: as many leaders
    /// as the limit, in both shards, and every other question refused. A question in flight is
    /// still joined, whichever shard holds it, and once the leaders go, every place is back. Break:
    /// hold each shard's own count to the limit in place of the one count, and twice as many lead.
    #[test]
    fn a_flood_of_random_names_over_two_shards_keeps_the_bound() {
        let flight = Arc::new(InFlight::<u32>::sharded(64, 2));
        let asked = random_requests(1_000);
        let mut leaders = Vec::new();
        let mut refused = 0;
        for request in &asked {
            match flight.join(request) {
                Joined::Leader(leader) => leaders.push(leader),
                Joined::Refused => refused += 1,
                Joined::Waiter(_) => panic!("no question was asked twice"),
            }
        }
        assert_eq!((leaders.len(), refused), (64, 936));
        assert_eq!(flight.len(), 64);
        assert_eq!(sizes(&flight).iter().sum::<usize>(), 64);
        assert!(
            sizes(&flight).iter().all(|size| *size > 0),
            "both shards hold questions: {:?}",
            sizes(&flight)
        );
        let held: Vec<&Request<'static>> = leaders.iter().map(|leader| &leader.key).collect();
        for request in held {
            assert!(matches!(flight.join(request), Joined::Waiter(_)));
        }
        drop(leaders);
        assert!(flight.is_empty());
        assert_eq!(sizes(&flight), vec![0, 0]);
        assert!(matches!(flight.join(&asked[999]), Joined::Leader(_)));
    }

    /// An admission that refuses or panics gives its place in the bound back, so a flight of one
    /// slot still leads the next caller. Break: drop the release of `Place`, and the next caller is
    /// refused for good.
    #[test]
    fn an_admission_that_fails_gives_its_place_back() {
        let flight = Arc::new(InFlight::<u32>::sharded(1, 2));
        let asked = request("www");
        let denied = flight.join_admitted(&asked, || Err::<(), &str>("over"));
        assert_eq!(denied.err(), Some("over"));
        assert!(flight.is_empty(), "a refusal kept its place");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            flight.join_admitted(&asked, || -> Result<(), ()> {
                panic!("the admission fails")
            })
        }));
        assert!(panicked.is_err());
        assert!(flight.is_empty(), "a panic kept its place");
        assert!(matches!(flight.join(&request("mail")), Joined::Leader(_)));
    }

    /// The end of a question gives its place back before its shard is let go, so a caller that
    /// joins the same question in that moment leads, even in a flight of one slot, which root
    /// priming has. Break: give the place back after the hook, and the caller is refused.
    #[test]
    fn the_next_leader_of_a_question_finds_its_place_free() {
        let flight = Arc::new(InFlight::<u32>::sharded(1, 2));
        let asked = request("www");
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("the first leads");
        };
        let led = Arc::new(Mutex::new(None));
        let (again, seen) = (Arc::clone(&flight), Arc::clone(&led));
        let question = asked.clone();
        flight.after_forget(move || {
            let joined = again.join(&question);
            *locked(&seen) = Some(matches!(joined, Joined::Leader(_)));
        });
        drop(leader);
        assert_eq!(*locked(&led), Some(true), "the next caller was refused");
        assert!(flight.is_empty());
    }

    /// The gauge is set from the count of open questions, so a question opened before a recorder
    /// is installed and closed after it leaves the gauge at 0, not at -1. Break: step the gauge up
    /// and down in place of the set, and it reads -1.
    #[test]
    fn a_question_opened_before_the_recorder_leaves_the_gauge_at_zero() {
        let total: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
        let flight = Arc::new(InFlight::<u32>::counting_into(8, 2, total));
        let Joined::Leader(leader) = flight.join(&request("www")) else {
            panic!("the first leads");
        };
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || drop(leader));
        let gauge = handle
            .render()
            .lines()
            .find_map(|line| {
                line.strip_prefix(&format!("{} ", telemetry::INFLIGHT))
                    .map(str::to_owned)
            })
            .expect("the gauge is written");
        assert_eq!(gauge, "0");
        assert_eq!(total.load(Ordering::Relaxed), 0);
    }

    /// A request that borrows the bytes of a packet, in other letters, joins the flight that an
    /// owned one opened. Sixteen names, so a shard picked by anything else misses one of them in all
    /// but one run in 65,536. Break: pick the shard by the text of the name as it came, which keeps
    /// the case, and one leads a second flight.
    #[test]
    fn a_borrowed_request_joins_the_flight_of_its_name() {
        let flight = Arc::new(InFlight::<u32>::sharded(32, 2));
        let leaders: Vec<Leader<u32>> = (0..16)
            .map(|at| match flight.join(&request(&format!("www{at}"))) {
                Joined::Leader(leader) => leader,
                _ => panic!("the first leads"),
            })
            .collect();
        for at in 0..16 {
            let label = format!("WwW{at}");
            let mut packet = vec![u8::try_from(label.len()).unwrap()];
            packet.extend_from_slice(label.as_bytes());
            packet.extend_from_slice(b"\x07EXAMPLE\x03com\x00");
            let borrowed = Request::new(Question {
                name: Name::parse(&packet, 0).unwrap().0,
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            assert!(
                matches!(flight.join(&borrowed), Joined::Waiter(_)),
                "www{at} led a second flight"
            );
        }
        assert_eq!(flight.len(), 16);
        drop(leaders);
    }

    /// The leader removes the question, once, whatever happened to it. A leader
    /// that panicked or was cancelled must not leave a question nobody will
    /// answer, because every later caller would wait for a query that is not
    /// running.
    #[test]
    fn dropping_the_leader_forgets_the_question() {
        let flight = flight();
        let Joined::Leader(leader) = flight.join(&request("www")) else {
            panic!("lead");
        };
        assert_eq!(flight.len(), 1);
        drop(leader);
        assert!(flight.is_empty(), "a question outlived its leader");

        assert!(matches!(flight.join(&request("www")), Joined::Leader(_)));
    }

    #[tokio::test]
    async fn every_waiter_gets_the_answer() {
        let flight = flight();
        let asked = request("www");
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };

        let waiters: Vec<_> = (0..50)
            .map(|_| match flight.join(&asked) {
                Joined::Waiter(waiting) => waiting,
                _ => panic!("every one of these must wait"),
            })
            .collect();

        leader.finish(7);
        for mut waiter in waiters {
            assert_eq!(waiter.recv().await, Some(7));
        }
        assert!(flight.is_empty(), "finishing must forget the question");
    }

    /// Install a hook that joins `asked` from inside the next finish, after the send and before
    /// the leader leaves, and keeps what the join got.
    fn join_after_the_send<T: Clone + Send + Sync + 'static>(
        flight: &Arc<InFlight<T>>,
        asked: &Request<'static>,
        times: usize,
    ) -> Arc<Mutex<Vec<Joined<T>>>> {
        let joined = Arc::new(Mutex::new(Vec::new()));
        let (into, asked, from) = (Arc::clone(&joined), asked.clone(), Arc::clone(flight));
        flight.after_send(move || {
            for _ in 0..times {
                into.lock().unwrap().push(from.join(&asked));
            }
        });
        joined
    }

    /// The moment that was once an open question: a waiter joins after the leader sent its answer
    /// and before it left, inside the real finish. It reads the answer that was sent. On the
    /// broadcast channel this used before, it subscribed after the send, heard the channel close,
    /// and its client got SERVFAIL.
    #[tokio::test]
    async fn a_waiter_that_joins_after_the_send_takes_the_answer() {
        let flight = flight();
        let mut asked = request("www");
        // A query that reads no cache where no validator runs, so nothing but the flight can
        // answer it.
        asked.dnssec_ok = true;
        let joined = join_after_the_send(&flight, &asked, 1);
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };

        leader.finish(9);

        let late = joined.lock().unwrap().pop();
        let Some(Joined::Waiter(mut late)) = late else {
            panic!("the question was gone before its leader left");
        };
        assert!(flight.is_empty(), "the leader left");
        assert_eq!(late.recv().await, Some(9));
    }

    /// What one join came to, once every leader has finished or gone.
    #[derive(Debug, PartialEq, Eq)]
    enum Came {
        Took(u32),
        Closed,
        Led,
    }

    /// Play one flight for `asked` with two waiters, the first joining at point `at[0]` and the
    /// second at `at[1]`. Point 0 is before the finish, 1 is between the send and the leader
    /// leaving, and 2 is after it left. A leader that leaves without an answer has points 0 and 1
    /// alone. A waiter that leads the next flight leaves it without an answer.
    async fn play(answer: Option<u32>, at: [u8; 2]) -> [Came; 2] {
        let flight = flight();
        let asked = request("www");
        let joins = Arc::new(Mutex::new(Vec::new()));
        let join_at = |point: u8, into: &Mutex<Vec<Joined<u32>>>| {
            for when in at {
                if when == point {
                    into.lock().unwrap().push(flight.join(&asked));
                }
            }
        };
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };
        join_at(0, &joins);
        match answer {
            Some(answer) => {
                let inside = at.iter().filter(|when| **when == 1).count();
                let joined = join_after_the_send(&flight, &asked, inside);
                leader.finish(answer);
                joins.lock().unwrap().append(&mut joined.lock().unwrap());
                join_at(2, &joins);
            }
            None => {
                drop(leader);
                join_at(1, &joins);
            }
        }

        let joins = std::mem::take(&mut *joins.lock().unwrap());
        let mut leaders = Vec::new();
        let mut waiting = Vec::new();
        for joined in joins {
            match joined {
                Joined::Leader(leader) => {
                    leaders.push(leader);
                    waiting.push(None);
                }
                Joined::Waiter(waiter) => waiting.push(Some(waiter)),
                Joined::Refused => panic!("one question is far below the bound"),
            }
        }
        drop(leaders);
        let mut came = Vec::new();
        for waiter in waiting {
            came.push(match waiter {
                None => Came::Led,
                Some(mut waiter) => {
                    let heard = tokio::time::timeout(Duration::from_secs(5), waiter.recv())
                        .await
                        .expect("every leader is gone, so every waiter hears something");
                    heard.map_or(Came::Closed, Came::Took)
                }
            });
        }
        assert!(flight.is_empty(), "a question outlived its leaders");
        came.try_into().expect("two waiters")
    }

    /// Every place two waiters can join one flight. Each takes the answer, hears that the leader
    /// went away without one, or leads the next flight. A second waiter that joins after the first
    /// one led waits on that next flight, and none of the cases loses a waiter.
    #[tokio::test]
    async fn every_join_point_takes_the_answer_or_leads_the_next_flight() {
        use Came::{Closed, Led, Took};
        let answered = [
            ([0, 0], [Took(7), Took(7)]),
            ([0, 1], [Took(7), Took(7)]),
            ([0, 2], [Took(7), Led]),
            ([1, 1], [Took(7), Took(7)]),
            ([1, 2], [Took(7), Led]),
            // The first leads the next flight and the second waits on it. That flight ends with
            // no answer here, so the second hears it close.
            ([2, 2], [Led, Closed]),
        ];
        for (at, expected) in answered {
            assert_eq!(
                play(Some(7), at).await,
                expected,
                "an answer, joined at {at:?}"
            );
        }
        let vanished = [
            ([0, 0], [Closed, Closed]),
            ([0, 1], [Closed, Led]),
            ([1, 1], [Led, Closed]),
        ];
        for (at, expected) in vanished {
            assert_eq!(
                play(None, at).await,
                expected,
                "no answer, joined at {at:?}"
            );
        }
    }

    /// The answer kept for a late waiter lives as long as that waiter and no longer. The leader
    /// has left, and the waiter that goes away without reading it frees it.
    #[tokio::test]
    async fn a_late_waiter_that_leaves_frees_the_answer() {
        let flight = Arc::new(InFlight::<Arc<u32>>::new(4));
        let asked = request("www");
        let joined = join_after_the_send(&flight, &asked, 1);
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };
        let answer = Arc::new(5);

        leader.finish(Arc::clone(&answer));
        assert!(flight.is_empty(), "the leader left");
        assert_eq!(
            Arc::strong_count(&answer),
            2,
            "the channel keeps the answer for the late waiter"
        );
        drop(joined.lock().unwrap().pop());
        assert_eq!(
            Arc::strong_count(&answer),
            1,
            "the answer outlived every holder"
        );
    }

    /// A waiter sees the flight end when the leader leaves, and not before. A waiter that read an
    /// answer only the leader can use waits for that before it joins again.
    #[tokio::test]
    async fn a_waiter_sees_the_flight_end_when_the_leader_leaves() {
        let flight = flight();
        let asked = request("www");
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };
        let Joined::Waiter(mut waiting) = flight.join(&asked) else {
            panic!("the question is in flight");
        };
        assert!(
            tokio::time::timeout(Duration::ZERO, waiting.ended())
                .await
                .is_err(),
            "the flight ended while its leader was still asking"
        );
        leader.finish(7);
        assert_eq!(waiting.recv().await, Some(7));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiting.ended())
                .await
                .is_ok(),
            "the leader left, and the flight did not end"
        );
    }

    /// The two counters count clients alone. An answer counts as handed out each time a client
    /// reads it, and as abandoned where a client waited and no client read it, counted once the last
    /// holder lets go. The server's own lookup and a prefetch are no client.
    #[test]
    fn an_answer_counts_where_a_client_reads_it() {
        // Who leads, who waits and how, and the answers and the abandoned answers. By hand.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Case {
            /// The server's own lookup leads and reads its own answer.
            BackgroundOnly,
            /// A client leads and reads.
            ClientLeads,
            /// A client leads, gives up before the answer, and nobody else waits.
            ClientLeadsAndGivesUp,
            /// A prefetch leads, and nobody waits.
            PrefetchAlone,
            /// A prefetch leads, a client joins and reads.
            PrefetchJoinerReads,
            /// A prefetch leads, a client joins and gives up before the answer.
            PrefetchJoinerGivesUp,
            /// A client joins after the send and reads.
            JoinsAfterTheSendAndReads,
            /// A client joins after the send and goes away without waiting.
            JoinsAfterTheSendAndLeaves,
            /// A client waits, and the leader goes away without an answer.
            LeaderVanishes,
        }
        let cases = [
            (Case::BackgroundOnly, (0, 0)),
            (Case::ClientLeads, (1, 0)),
            (Case::ClientLeadsAndGivesUp, (0, 1)),
            (Case::PrefetchAlone, (0, 0)),
            (Case::PrefetchJoinerReads, (1, 0)),
            (Case::PrefetchJoinerGivesUp, (0, 1)),
            (Case::JoinsAfterTheSendAndReads, (1, 0)),
            (Case::JoinsAfterTheSendAndLeaves, (0, 0)),
            (Case::LeaderVanishes, (0, 0)),
        ];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (case, expected) in cases {
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::with_local_recorder(&recorder, || {
                runtime.block_on(count_one(case));
            });
            let count = |name: &str| {
                handle
                    .render()
                    .lines()
                    .find_map(|line| line.strip_prefix(&format!("{name} ")))
                    .map_or(0, |value| value.parse::<u64>().unwrap())
            };
            assert_eq!(
                (
                    count(telemetry::COALESCED_SENT),
                    count(telemetry::ABANDONED)
                ),
                expected,
                "{case:?}: the answers, and the abandoned answers"
            );
        }

        async fn count_one(case: Case) {
            use Case::*;
            let flight = flight();
            let asked = request("www");
            let late = matches!(case, JoinsAfterTheSendAndReads | JoinsAfterTheSendAndLeaves)
                .then(|| join_after_the_send(&flight, &asked, 1));
            let Joined::Leader(leader) = flight.join(&asked) else {
                panic!("lead");
            };
            // The leader's own reader. A prefetch never reads it.
            let mut own = leader.subscribe();
            let mut joiner = match case {
                PrefetchJoinerReads | PrefetchJoinerGivesUp | LeaderVanishes => {
                    match flight.join(&asked) {
                        Joined::Waiter(waiting) => Some(waiting),
                        _ => panic!("the question is in flight"),
                    }
                }
                _ => None,
            };
            // To give up is to wait once and go away before the answer.
            let gave_up = match (case, joiner.as_mut()) {
                (ClientLeadsAndGivesUp, _) => {
                    tokio::time::timeout(Duration::ZERO, own.recv_for_client())
                        .await
                        .is_err()
                }
                (PrefetchJoinerGivesUp | LeaderVanishes, Some(joiner)) => {
                    tokio::time::timeout(Duration::ZERO, joiner.recv_for_client())
                        .await
                        .is_err()
                }
                _ => true,
            };
            assert!(
                gave_up,
                "{case:?}: the answer came before the client gave up"
            );
            match case {
                LeaderVanishes => drop(leader),
                _ => leader.finish(7),
            }
            let late = late.and_then(|late| late.lock().unwrap().pop());
            match (case, late, joiner.as_mut()) {
                (BackgroundOnly, None, None) => assert_eq!(own.recv().await, Some(7)),
                (ClientLeads, None, None) => assert_eq!(own.recv_for_client().await, Some(7)),
                (PrefetchJoinerReads, None, Some(joiner)) => {
                    assert_eq!(joiner.recv_for_client().await, Some(7));
                }
                (LeaderVanishes, None, Some(joiner)) => {
                    assert_eq!(joiner.recv_for_client().await, None);
                }
                (JoinsAfterTheSendAndReads, Some(Joined::Waiter(mut late)), None) => {
                    assert_eq!(late.recv_for_client().await, Some(7));
                }
                (JoinsAfterTheSendAndLeaves, Some(Joined::Waiter(late)), None) => drop(late),
                (ClientLeadsAndGivesUp | PrefetchAlone | PrefetchJoinerGivesUp, None, _) => {}
                (case, ..) => panic!("{case:?}: the flight did not go as planned"),
            }
        }
    }
}
