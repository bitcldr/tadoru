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
//!
//! See `docs/02-forwarder-and-cache/04-request-coalescing.md`.

use std::collections::HashMap;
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
#[derive(Debug)]
pub struct InFlight<T> {
    asking: Mutex<HashMap<Request<'static>, Asking<T>>>,
    limit: usize,
    /// Whether this one feeds the coalescing metrics. The pipeline's does. Root priming has one of
    /// its own with one slot, and its gauge of one or zero would overwrite the pipeline's.
    counted: bool,
    #[cfg(test)]
    after_send: AfterSend,
    /// Every join, the leaders' included, so a test can count how often a caller joined.
    #[cfg(test)]
    joins: std::sync::atomic::AtomicUsize,
}

/// One question in flight: the channel its answer goes out on.
///
/// A watch channel and not a broadcast one. A broadcast receiver hears only what is sent after it
/// subscribed, so a waiter that joined after the leader sent and before it left heard the channel
/// close, and its client got SERVFAIL. A query with DO or CD and no validator reads no cache, so
/// nothing saved it. A watch channel keeps the value it was sent, so a waiter that joins at any
/// moment before the leader leaves reads the answer, and the send is one step with nothing to
/// order around it (`02-forwarder-and-cache/04-request-coalescing.md`).
#[derive(Debug)]
struct Asking<T> {
    /// `None` until the leader answers, and the answer after that, for as long as a leader or a
    /// waiter holds the channel.
    answer: watch::Sender<Option<T>>,
}

impl<T> Asking<T> {
    fn new() -> Self {
        let (answer, _) = watch::channel(None);
        Self { answer }
    }

    /// The same question, for the leader to send on. The map keeps the other.
    fn share(&self) -> Self {
        Self {
            answer: self.answer.clone(),
        }
    }

    fn waiting(&self) -> Waiting<T> {
        Waiting {
            answer: self.answer.subscribe(),
        }
    }
}

/// What a waiter holds: the channel of one question in flight.
///
/// It reads the answer whether the leader sends it after this joined or had sent it before.
pub struct Waiting<T> {
    answer: watch::Receiver<Option<T>>,
}

impl<T: Clone> Waiting<T> {
    /// The answer, once the leader sends it, or at once where it already has. `None` where the
    /// leader went away without one, which a panic in its task does.
    pub async fn recv(&mut self) -> Option<T> {
        let found = self.answer.wait_for(Option::is_some).await.ok()?;
        (*found).clone()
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
        Self {
            asking: Mutex::new(HashMap::new()),
            limit,
            counted: true,
            #[cfg(test)]
            after_send: AfterSend(Mutex::new(None)),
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

    fn forget(&self, key: &Request<'static>) {
        let gone = {
            let mut asking = locked(&self.asking);
            let gone = asking.remove(key);
            if self.counted {
                #[allow(clippy::cast_precision_loss)]
                gauge!(telemetry::INFLIGHT).set(asking.len() as f64);
            }
            gone
        };
        // Outside the lock, so the end of a question frees nothing while every other join waits.
        drop(gone);
    }

    /// How many questions are in flight. For tests and for the gauge.
    pub fn len(&self) -> usize {
        locked(&self.asking).len()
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
    pub fn join(self: &Arc<Self>, request: &Request<'static>) -> Joined<T> {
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
    /// waited on a leader that was never going to ask
    /// (`05-recursive-resolver/07-rate-limiting.md`).
    pub fn join_admitted<P, E>(
        self: &Arc<Self>,
        request: &Request<'static>,
        admit: impl FnOnce() -> Result<P, E>,
    ) -> Result<Admitted<T, P>, E> {
        let mut asking = locked(&self.asking);
        #[cfg(test)]
        self.joins
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // No copy on this path. A waiter is the common case under load, and
        // the bound counts questions rather than clients precisely so that a
        // client costs nothing that grows. A subscription is a count and a
        // version; the answer, sent or not, is not copied here.
        if let Some(question) = asking.get(request) {
            if self.counted {
                counter!(telemetry::COALESCED).increment(1);
            }
            return Ok(Admitted::Waiter(question.waiting()));
        }

        if asking.len() >= self.limit {
            if self.counted {
                counter!(telemetry::INFLIGHT_REFUSED).increment(1);
            }
            return Ok(Admitted::Refused);
        }
        let permit = admit()?;

        // Only the leader's key is kept, because only the leader's key goes
        // in the map.
        let key = request.clone();
        let question = Asking::new();
        asking.insert(key.clone(), question.share());
        if self.counted {
            #[allow(clippy::cast_precision_loss)]
            gauge!(telemetry::INFLIGHT).set(asking.len() as f64);
        }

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
        self.hand_over(answer, true);
    }

    /// Hand the answer over for a flight nobody had to wait on, which a prefetch is
    /// (`06-advanced-cache/02-prefetch.md`). The clients that joined it are counted as coalesced,
    /// and an answer with no receiver left is not counted as abandoned: a prefetch has no client to
    /// give up.
    pub fn finish_unwatched(self, answer: T) {
        self.hand_over(answer, false);
    }

    fn hand_over(self, answer: T, awaited: bool) {
        self.asking.answer.send_modify(|slot| *slot = Some(answer));
        if self.flight.counted {
            match self.asking.answer.receiver_count() {
                // Everybody left before the answer arrived. Not a failure: the cache is already
                // written, so the query still paid for itself. A climbing count here means
                // resolution is slower than the clients' patience, which is visible no other way.
                0 if awaited => counter!(telemetry::ABANDONED).increment(1),
                0 => {}
                // The number this feature exists to produce: how many clients one upstream query
                // answered.
                waiters => counter!(telemetry::COALESCED_SENT).increment(waiters as u64),
            }
        }
        #[cfg(test)]
        self.flight.after_send.run();
        // `self` is dropped here, which forgets the question.
    }
}

impl<T> Drop for Leader<T> {
    fn drop(&mut self) {
        self.flight.forget(&self.key);
    }
}

/// What a test runs inside the next leader's finish, after the send and before the leader leaves.
#[cfg(test)]
struct AfterSend(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl AfterSend {
    fn run(&self) {
        let hook = locked(&self.0).take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for AfterSend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AfterSend")
    }
}

#[cfg(test)]
impl<T> InFlight<T> {
    /// Run `hook` once, in the next leader's finish, after its answer went out and before it
    /// leaves. A test joins there, which no ordering of tasks can arrange.
    pub fn after_send(&self, hook: impl FnOnce() + Send + 'static) {
        *locked(&self.after_send.0) = Some(Box::new(hook));
    }
}

#[cfg(test)]
impl<T> InFlight<T> {
    /// How many joins there were, the leaders' included.
    pub(crate) fn joins(&self) -> usize {
        self.joins.load(std::sync::atomic::Ordering::Relaxed)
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

    /// The moment the open line of `04-request-coalescing.md` named: a waiter joins after the
    /// leader sent its answer and before it left, inside the real finish. It reads the answer
    /// that was sent. On the broadcast channel this used before, it subscribed after the send,
    /// heard the channel close, and its client got SERVFAIL.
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
}
