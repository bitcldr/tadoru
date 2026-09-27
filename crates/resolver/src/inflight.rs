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
use std::sync::{Arc, Mutex};

use metrics::{counter, gauge};
use tokio::sync::broadcast;

use crate::request::Request;
use crate::telemetry;

/// How many waiters one question can notify before the oldest answer is lost.
///
/// The channel holds answers, not waiters, and there is only ever one answer
/// per question. One slot would do; a few give room for a leader that sends
/// before every waiter has subscribed.
const CHANNEL_DEPTH: usize = 4;

/// What joining a question got you.
pub enum Joined<T> {
    /// Nobody was asking, so you are the one who asks. Hold this until the
    /// answer is ready, then hand it over with [`Leader::finish`].
    Leader(Leader<T>),
    /// Somebody is already asking. Wait on this.
    Waiter(broadcast::Receiver<T>),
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
    Waiter(broadcast::Receiver<T>),
    /// Too many distinct questions are in flight.
    Refused,
}

/// The questions with a query already in flight, and who is waiting for each.
///
/// One sender per question rather than a list of channels per waiter. A list
/// allocates per waiter, which is the thing the bound exists to prevent; a
/// broadcast sender allocates per question, and a waiter costs a receiver.
#[derive(Debug)]
pub struct InFlight<T> {
    asking: Mutex<HashMap<Request<'static>, broadcast::Sender<T>>>,
    limit: usize,
    /// Whether this one feeds the coalescing metrics. The pipeline's does. Root priming has one of
    /// its own with one slot, and its gauge of one or zero would overwrite the pipeline's.
    counted: bool,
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
        let mut asking = match self.asking.lock() {
            Ok(asking) => asking,
            Err(poisoned) => poisoned.into_inner(),
        };
        asking.remove(key);
        if self.counted {
            #[allow(clippy::cast_precision_loss)]
            gauge!(telemetry::INFLIGHT).set(asking.len() as f64);
        }
    }

    /// How many questions are in flight. For tests and for the gauge.
    pub fn len(&self) -> usize {
        match self.asking.lock() {
            Ok(asking) => asking.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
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
        let mut asking = match self.asking.lock() {
            Ok(asking) => asking,
            // A panic while holding this lock leaves the map intact: it is a
            // map of questions being asked, and carrying on with what is there
            // is better than refusing every query from now on.
            Err(poisoned) => poisoned.into_inner(),
        };

        // No copy on this path. A waiter is the common case under load, and
        // the bound counts questions rather than clients precisely so that a
        // client costs nothing that grows.
        if let Some(sender) = asking.get(request) {
            if self.counted {
                counter!(telemetry::COALESCED).increment(1);
            }
            return Ok(Admitted::Waiter(sender.subscribe()));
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
        let (sender, _) = broadcast::channel(CHANNEL_DEPTH);
        asking.insert(key.clone(), sender.clone());
        if self.counted {
            #[allow(clippy::cast_precision_loss)]
            gauge!(telemetry::INFLIGHT).set(asking.len() as f64);
        }

        Ok(Admitted::Leader(
            Leader {
                flight: Arc::clone(self),
                key,
                sender,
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
    sender: broadcast::Sender<T>,
}

impl<T: Clone> Leader<T> {
    /// A receiver for the leader's own use.
    ///
    /// The leader waits on the same channel as everybody else, because the
    /// query runs in a task of its own. A leader that ran the query inline
    /// would let one client's disconnection cancel a query several others are
    /// waiting for.
    pub fn subscribe(&self) -> broadcast::Receiver<T> {
        self.sender.subscribe()
    }

    /// Hand the answer over and stop leading.
    ///
    /// The caller must have written the cache **before** calling this. The
    /// order is load-bearing: the cache is written, then the answer is sent,
    /// then the question is forgotten. A waiter that subscribes between the
    /// send and the removal finds nothing on the channel, and the rule that
    /// saves it is that it looks in the cache again before waiting.
    pub fn finish(self, answer: T) {
        let sent = self.sender.send(answer);
        if !self.flight.counted {
            return;
        }
        match sent {
            // The number this feature exists to produce: how many clients one
            // upstream query answered.
            Ok(waiters) => counter!(telemetry::COALESCED_SENT).increment(waiters as u64),
            // Everybody left before the answer arrived. Not a failure: the
            // cache is already written, so the query still paid for itself. A
            // climbing count here means resolution is slower than the clients'
            // patience, which is visible no other way.
            Err(_) => counter!(telemetry::ABANDONED).increment(1),
        }
        // `self` is dropped here, which forgets the question.
    }
}

impl<T: Clone> Leader<T> {
    /// Hand the answer over for a flight nobody had to wait on, which a prefetch is
    /// (`06-advanced-cache/02-prefetch.md`). The clients that joined it are counted as coalesced,
    /// and an answer with no receiver left is not counted as abandoned: a prefetch has no client to
    /// give up.
    pub fn finish_unwatched(self, answer: T) {
        let sent = self.sender.send(answer);
        if self.flight.counted
            && let Ok(waiters) = sent
        {
            counter!(telemetry::COALESCED_SENT).increment(waiters as u64);
        }
    }
}

impl<T> Drop for Leader<T> {
    fn drop(&mut self) {
        self.flight.forget(&self.key);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, Question, RecordType};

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

        let mut waiters: Vec<_> = (0..50)
            .map(|_| match flight.join(&asked) {
                Joined::Waiter(rx) => rx,
                _ => panic!("every one of these must wait"),
            })
            .collect();

        leader.finish(7);
        for waiter in &mut waiters {
            assert_eq!(waiter.recv().await.unwrap(), 7);
        }
        assert!(flight.is_empty(), "finishing must forget the question");
    }

    /// A waiter that subscribed after the answer was sent hears nothing, which
    /// is the window the cache re-check exists to close. This test states the
    /// behaviour so the caller's rule has a reason on record.
    #[tokio::test]
    async fn a_waiter_that_arrives_after_the_send_hears_nothing() {
        let flight = flight();
        let asked = request("www");
        let Joined::Leader(leader) = flight.join(&asked) else {
            panic!("lead");
        };

        // Sent before this waiter subscribes, and the question is still in the
        // map because `finish` sends before it forgets.
        let sender = leader.sender.clone();
        let _ = sender.send(9);
        let Joined::Waiter(mut late) = flight.join(&asked) else {
            panic!("the question is still in flight");
        };
        drop(leader);

        assert!(
            late.try_recv().is_err(),
            "a late waiter must not be relied on to hear the answer"
        );
    }
}
