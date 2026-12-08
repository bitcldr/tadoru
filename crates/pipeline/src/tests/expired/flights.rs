//! The flights of a question whose work read the cell of a copy: a waiter takes no answer that held
//! at the clock of its leader alone, and asks once more at its own clock.

use super::*;
use std::sync::atomic::AtomicUsize;

/// The name whose questions U holds and counts.
const HELD: &str = "alias.example.";

/// Whether the bytes of `query` ask for [`HELD`].
pub(super) fn asks_the_held_name(query: &[u8]) -> bool {
    Message::parse(query).is_ok_and(|query| {
        query
            .questions
            .first()
            .is_some_and(|question| question.name == Name::from_text(HELD).unwrap())
    })
}

/// U, a loopback upstream that answers each query by its `answer`. It holds the reply to each
/// query of [`HELD`] until the test lets it go, by its place in the order of arrival, 1 for the
/// first, and counts those queries. Every other query is answered at once.
pub(super) struct Held {
    pub(super) upstream: Upstream,
    pub(super) asked: Arc<AtomicUsize>,
    gates: Arc<Mutex<Vec<Arc<tokio::sync::Notify>>>>,
}

impl Held {
    /// U, whose reply to each query is the one that `answer` writes, with AA clear.
    pub(super) async fn new(
        answer: impl Fn(&Message<'_>, &mut Message<'static>) + Send + Sync + 'static,
    ) -> Self {
        Self::replying(move |bytes| {
            let query = Message::parse(bytes).ok()?;
            let mut reply = Message::response_to(&query, 4096).into_owned();
            answer(&query, &mut reply);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            Some(out)
        })
        .await
    }

    /// U, whose reply to the bytes of each query is the one that `reply` gives.
    pub(super) async fn replying(
        reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let gates: Arc<Mutex<Vec<Arc<tokio::sync::Notify>>>> = Arc::default();
        let (counted, held, reply) = (Arc::clone(&asked), Arc::clone(&gates), Arc::new(reply));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let query = buffer[..len].to_vec();
                // The questions of a chain of trust are answered at once, and counted nowhere.
                if !asks_the_held_name(&query) {
                    if let Some(out) = reply(&query) {
                        let _ = socket.send_to(&out, from).await;
                    }
                    continue;
                }
                let at = counted.fetch_add(1, Ordering::SeqCst);
                let gate = Self::gate(&held, at);
                let (socket, reply) = (Arc::clone(&socket), Arc::clone(&reply));
                tokio::spawn(async move {
                    gate.notified().await;
                    if let Some(out) = reply(&query) {
                        let _ = socket.send_to(&out, from).await;
                    }
                });
            }
        });
        Self {
            upstream: Upstream::udp([local]),
            asked,
            gates,
        }
    }

    /// The gate of the query at `at`, counted from 0, made where it is not yet.
    fn gate(gates: &Mutex<Vec<Arc<tokio::sync::Notify>>>, at: usize) -> Arc<tokio::sync::Notify> {
        let mut gates = gates.lock().unwrap();
        while gates.len() <= at {
            gates.push(Arc::default());
        }
        Arc::clone(&gates[at])
    }

    /// Let the reply to the query of place `nth` go, now or as soon as it comes.
    pub(super) fn release(&self, nth: usize) {
        Self::gate(&self.gates, nth - 1).notify_one();
    }

    /// Wait, with a bound of 5 s, until U heard `count` queries.
    pub(super) async fn reaches(&self, count: usize) {
        asked_reaches(&self.asked, count).await;
    }

    pub(super) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

/// U of the tests of the check of rebinding: `alias.example.` is a CNAME to `www.copy.test.`, and
/// every other name NXDOMAIN.
async fn aliasing_into_the_copy() -> Held {
    Held::new(|query, reply| {
        if query.questions[0].name == Name::from_text("alias.example.").unwrap() {
            reply.answers.push(alias("alias.example", "www.copy.test"));
        } else {
            reply.set_rcode(Rcode::NXDOMAIN);
        }
    })
    .await
}

/// A service of `set` that forwards to U, with the check of rebinding on, and with `wait` as its
/// stale wait.
fn forwarding_to(held: &Held, set: Zones, stale: Option<Duration>) -> DnsService {
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![held.upstream.clone()]),
        zones: Arc::new(set),
        rebinding: tadoru_core::Rebinding::default(),
        recursion: everybody(),
        stale_wait: stale.unwrap_or(DnsService::DEFAULT_STALE_WAIT),
        ..settings()
    });
    if stale.is_some() {
        let limits = cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
        service
            .inner
            .cache
            .reload(TtlLimits::default(), limits, Cache::DEFAULT_BYTES);
    }
    service
}

/// A query of `name` for A at `clock`, spawned.
pub(super) fn ask_at(
    service: &DnsService,
    name: &str,
    clock: Clock,
) -> tokio::task::JoinHandle<Message<'static>> {
    asking_at(service, query_for(&wire_of(name), RecordType::A), clock)
}

/// A query of `name` for A at `clock` with an OPT record, so the answer can carry an Extended DNS
/// Error, spawned.
pub(super) fn ask_edns_at(
    service: &DnsService,
    name: &str,
    clock: Clock,
) -> tokio::task::JoinHandle<Message<'static>> {
    asking_at(
        service,
        query_with_edns(&wire_of(name), RecordType::A, 1232),
        clock,
    )
}

/// The query of the bytes `query` at `clock`, spawned.
pub(super) fn asking_at(
    service: &DnsService,
    query: Vec<u8>,
    clock: Clock,
) -> tokio::task::JoinHandle<Message<'static>> {
    let service = service.clone();
    tokio::spawn(async move {
        let mut out = Vec::new();
        let outcome = service
            .handle_at(&query, context(Transport::Udp), &mut out, &clock)
            .await;
        // A datagram past a limit of its client is dropped. It reads here as the REFUSED that
        // the limit gives over a stream.
        if outcome == Response::Drop {
            let query = Message::parse(&query).unwrap();
            let mut refused = Message::response_to(&query, 1232).into_owned();
            refused.set_rcode(Rcode::REFUSED);
            return refused;
        }
        assert_eq!(outcome, Response::Answered);
        Message::parse(&out).unwrap().into_owned()
    })
}

/// The moment `seconds` after `at`, or before it where `seconds` is below 0.
pub(super) fn moved(at: SystemTime, seconds: i64) -> SystemTime {
    let by = Duration::from_secs(seconds.unsigned_abs());
    match seconds < 0 {
        true => at - by,
        false => at + by,
    }
}

/// [`zones`] with `copy.test` a copy whose cell is at `cell`, seconds from `t`.
fn copy_at(t: SystemTime, cell: i64) -> (Zones, CopyDeadline) {
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], Stop::Expired);
    let cell_of = cells.into_iter().next().unwrap();
    cell_of.set(moved(t, cell));
    (set, cell_of)
}

/// Whether `message` answers NOERROR with the alias of U first.
fn the_alias(message: &Message<'_>) -> bool {
    message.rcode() == Rcode::NOERROR
        && matches!(message.answers.first(), Some(record)
            if record.rdata == RData::Cname(Name::from_text("www.copy.test.").unwrap()))
}

/// The codes of the Extended DNS Errors of `message`.
pub(super) fn codes(message: &Message<'_>) -> Vec<u16> {
    message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.expect("an option this server wrote").code().value())
            .collect()
    })
}

/// The rebinding refusal and two waiters of one flight. U answers `alias.example.` with a
/// CNAME to `www.copy.test.`, a name with a public address in the copy, so the check of rebinding
/// refuses the alias only where it reads the copy as stopped. T is the start of the test.
///
/// - Across an expiry: the cell is at T + 1,000 s. The leader W2 has the clock T + 2,000 s, and the
///   waiter W1 has T. The flight refuses, and W2 gets SERVFAIL. The answer is touched, so W1 takes
///   its retry and gets the CNAME with NOERROR. U hears two questions. A third query at T asks U
///   again. With the check of rebinding on, an answer whose alias leads into a zone of this server
///   is stored nowhere, touched or not, so this step does not test the rule of the stores. The
///   tests of a cut do (`cut.rs`).
/// - Across an extension: the cell is at T - 60 s. The leader W1 has T, and W2 has T + 2,000 s.
///   While U holds its reply, the cell moves to T + 1,000 s, so the flight passes the alias. W2
///   takes its retry at its own clock and gets SERVFAIL. U hears two questions.
/// - The baseline: the same flight under a published stop. W1 and W2 both get SERVFAIL, U hears one
///   question, and the refusal is stored nowhere.
///
/// Breaks: let a waiter take a touched answer, and W1 gets SERVFAIL in the first case. Run the
/// retry with the clock of the flight, and W1 gets SERVFAIL.
#[tokio::test]
async fn a_waiter_on_work_that_read_a_cell_asks_again_at_its_clock() {
    let t = SystemTime::now();
    let name = "alias.example";

    // Across an expiry.
    let held = aliasing_into_the_copy().await;
    let (set, _cell) = copy_at(t, 1_000);
    let service = forwarding_to(&held, set, None);
    let w2 = ask_at(&service, name, Clock::fixed(moved(t, 2_000)));
    held.reaches(1).await;
    let w1 = ask_at(&service, name, Clock::fixed(t));
    settle().await;
    held.release(1);
    held.reaches(2).await;
    held.release(2);
    let [w2, w1] = joined([w2, w1]).await;
    assert_eq!(
        w2.rcode(),
        Rcode::SERVFAIL,
        "expiry: the leader past the cell"
    );
    assert!(the_alias(&w1), "expiry: the waiter at T: {w1:?}");
    assert_eq!(held.asked(), 2, "expiry: the retry asked again");
    held.release(3);
    let [third] = joined([ask_at(&service, name, Clock::fixed(t))]).await;
    assert!(the_alias(&third), "the cache: {third:?}");
    assert_eq!(held.asked(), 3, "an alias into the copy is stored nowhere");

    // Across an extension.
    let held = aliasing_into_the_copy().await;
    let (set, cell) = copy_at(t, -60);
    let service = forwarding_to(&held, set, None);
    let w1 = ask_at(&service, name, Clock::fixed(t));
    held.reaches(1).await;
    let w2 = ask_at(&service, name, Clock::fixed(moved(t, 2_000)));
    settle().await;
    cell.set(moved(t, 1_000));
    held.release(1);
    held.reaches(2).await;
    held.release(2);
    let [w1, w2] = joined([w1, w2]).await;
    assert!(the_alias(&w1), "extension: the leader at T: {w1:?}");
    assert_eq!(
        w2.rcode(),
        Rcode::SERVFAIL,
        "extension: the waiter past the cell"
    );
    assert_eq!(held.asked(), 2, "extension: the retry asked again");

    // The baseline: a published stop.
    let held = aliasing_into_the_copy().await;
    let (set, _) = stopped_as(&zones(), &[expired("copy.test")], Stop::Published);
    let service = forwarding_to(&held, set, None);
    let w1 = ask_at(&service, name, Clock::fixed(t));
    held.reaches(1).await;
    let w2 = ask_at(&service, name, Clock::fixed(moved(t, 2_000)));
    settle().await;
    held.release(1);
    let [w1, w2] = joined([w1, w2]).await;
    assert_eq!(w1.rcode(), Rcode::SERVFAIL, "baseline: W1");
    assert_eq!(w2.rcode(), Rcode::SERVFAIL, "baseline: W2");
    assert_eq!(held.asked(), 1, "baseline: one flight, no retry");
    held.release(2);
    let [again] = joined([ask_at(&service, name, Clock::fixed(t))]).await;
    assert_eq!(again.rcode(), Rcode::SERVFAIL);
    assert_eq!(held.asked(), 2, "baseline: the refusal is stored nowhere");
}

/// The stale entry of `alias.example.`, a CNAME to `www.copy.test.` and the address of its target,
/// each with a lifetime of 1 s, written into the cache of `service` at the generation of the policy
/// in force, in the shared part of the ordinary route. The test waits past the lifetime, and no
/// publish comes after it.
async fn stale_alias(service: &DnsService) {
    for record in [
        alias("alias.example", "www.copy.test"),
        address_of("www.copy.test", [192, 0, 2, 80]),
    ] {
        let set = RecordSet::new(vec![Record {
            ttl: Ttl::new(1).unwrap(),
            ..record
        }])
        .unwrap();
        service.cache().insert(
            service.cache_generation(),
            set,
            tadoru_core::Kept::UNCHECKED,
            Instant::now(),
        );
    }
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        stale_held(service),
        "the stale entry is read before the flights"
    );
}

/// Whether the cache of `service` gives the stale entry of [`stale_alias`].
fn stale_held(service: &DnsService) -> bool {
    let policy = service.inner.policy.load_full();
    let forwarder = Arc::clone(policy.forwarder.as_ref().expect("the ordinary route"));
    let request = Request::new(Question {
        name: Name::from_text("alias.example.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    service.stale(&request, &policy, &forwarder).is_some()
}

/// The test of a waiter on touched work, on the stale path. Serve-stale is on with a stale wait of 2 s, and the cache
/// holds a stale entry of `alias.example.`, a CNAME to `www.copy.test.`. The case of the expiry:
/// W2 leads `race` with the clock T + 2,000 s, its flight refuses, so W2 sends the stale entry,
/// and its guard at its clock gives SERVFAIL. W1, with the clock T, joins as a waiter of the stale
/// path. The answer is touched, so W1 takes its retry inside the stale wait, and gets the fresh
/// CNAME with NOERROR and no Extended DNS Error 3. U hears two questions, and no prefix is held.
/// Break: let the waiter of `race` read a touched answer, and W1 sends the stale entry, with the
/// error 3, and U hears one question.
#[tokio::test]
async fn a_stale_waiter_on_work_that_read_a_cell_asks_again_in_its_wait() {
    let t = SystemTime::now();
    let name = "alias.example";
    let held = aliasing_into_the_copy().await;
    let (set, _cell) = copy_at(t, 1_000);
    let service = forwarding_to(&held, set, Some(Duration::from_secs(2)));
    stale_alias(&service).await;
    let w2 = ask_edns_at(&service, name, Clock::fixed(moved(t, 2_000)));
    held.reaches(1).await;
    let w1 = ask_edns_at(&service, name, Clock::fixed(t));
    settle().await;
    held.release(1);
    held.reaches(2).await;
    held.release(2);
    let [w2, w1] = joined([w2, w1]).await;
    assert_eq!(w2.rcode(), Rcode::SERVFAIL, "the leader past the cell");
    assert!(the_alias(&w1), "the waiter at T: {w1:?}");
    assert!(
        !codes(&w1).contains(&InfoCode::STALE_ANSWER.value()),
        "a fresh answer: {w1:?}"
    );
    assert_eq!(held.asked(), 2, "the retry asked again");
    assert!(service.inner.suppressed.is_empty(), "no prefix is held");
}

/// A stale wait that ends during the retry. The fixture of the stale waiter above, with a stale wait of
/// 200 ms. U holds its reply to the retry of W1 past the wait. At the end of the wait, W1 sends the
/// stale entry with the Extended DNS Error 3. The test then lets U reply: the retry ends in its own
/// task, and the counter of refreshes moves by one. Nothing is stored, so the cache still holds the
/// stale entry. Break: run the retry inside the wait with no task of its own, and the wait ends the
/// retry: the reply of U is never read, and the counter does not move.
#[test]
fn a_stale_wait_that_ends_in_the_retry_leaves_it_running() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let refreshed = [("trigger", "stale"), ("outcome", "refreshed")];
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let t = SystemTime::now();
            let name = "alias.example";
            let held = aliasing_into_the_copy().await;
            let (set, _cell) = copy_at(t, 1_000);
            let service = forwarding_to(&held, set, Some(Duration::from_millis(200)));
            stale_alias(&service).await;
            let w2 = ask_edns_at(&service, name, Clock::fixed(moved(t, 2_000)));
            held.reaches(1).await;
            let w1 = ask_edns_at(&service, name, Clock::fixed(t));
            settle().await;
            held.release(1);
            held.reaches(2).await;
            let [w2, w1] = joined([w2, w1]).await;
            assert_eq!(w2.rcode(), Rcode::SERVFAIL, "the leader past the cell");
            assert_eq!(w1.rcode(), Rcode::NOERROR, "the stale entry: {w1:?}");
            assert!(
                codes(&w1).contains(&InfoCode::STALE_ANSWER.value()),
                "the stale entry: {w1:?}"
            );
            let before = tally.labelled(cache::telemetry::REFRESHES, &refreshed);
            held.release(2);
            tokio::time::timeout(Duration::from_secs(5), async {
                while tally.labelled(cache::telemetry::REFRESHES, &refreshed) == before {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the retry ran on in its own task and counted its refresh");
            assert_eq!(
                tally.labelled(cache::telemetry::REFRESHES, &refreshed),
                before + 1
            );
            assert!(
                stale_held(&service),
                "nothing touched was stored over the stale entry"
            );
        });
    });
}

/// The steps of the test of a retry beside an open flight, up to the release of W1. W2 leads at
/// T + 2,000 s, W1 joins at T, and the flight refuses. W1 waits before the admission of its retry,
/// and W3 leads a new flight at T, whose reply U holds. Gives W1, W3 and the release of W1.
async fn up_to_the_retry(
    service: &DnsService,
    held: &Held,
    t: SystemTime,
) -> (
    tokio::task::JoinHandle<Message<'static>>,
    tokio::task::JoinHandle<Message<'static>>,
    Arc<tokio::sync::Notify>,
) {
    let name = "alias.example";
    let question = Question {
        name: Name::from_text("alias.example.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let (arrived, release) = crate::tests::hold_retry(question);
    let w2 = ask_at(service, name, Clock::fixed(moved(t, 2_000)));
    held.reaches(1).await;
    let w1 = ask_at(service, name, Clock::fixed(t));
    settle().await;
    held.release(1);
    // The retry passes the end of the flight that it read, so W2 left the table, and then waits.
    tokio::time::timeout(Duration::from_secs(5), arrived.notified())
        .await
        .expect("the retry of W1 reached its admission");
    let [w2] = joined([w2]).await;
    assert_eq!(w2.rcode(), Rcode::SERVFAIL, "the leader past the cell");
    let w3 = ask_at(service, name, Clock::fixed(t));
    held.reaches(2).await;
    (w1, w3, release)
}

/// A flight that opens while a waiter waits, and the two permits. The fixture of the test of a
/// waiter on touched work,
/// the case of the expiry. A hook of the test holds W1 before the admission of its retry, after the
/// flight of W2 left, and there W3 leads a new flight of the same question, whose reply U holds.
///
/// - W1 goes on. A flight is open, so W1 resolves alone, and U hears one more question. W1 gets the
///   CNAME while U still holds the reply to W3.
/// - The capacity case: the same steps with `max_resolutions` at 1, which the flight of W3 fills.
///   The retry of W1 gets the capacity refusal, and the counter of capacity refusals moves by one.
/// - The client case: the same steps, with the client of W1 at its limit of resolutions in flight,
///   which W3 of the same client fills. The retry gets the refusal of the limit.
///
/// Every wait has a bound of 5 s. Breaks: let the retry join the open flight, and W1 waits for W3
/// past the bound; take no permit for the retry, and W1 resolves with the capacity full.
#[test]
fn a_retry_beside_an_open_flight_resolves_alone_with_both_permits() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let t = SystemTime::now();

            // Alone.
            let held = aliasing_into_the_copy().await;
            let (set, _cell) = copy_at(t, 1_000);
            let service = forwarding_to(&held, set, None);
            let (w1, w3, release) = up_to_the_retry(&service, &held, t).await;
            release.notify_one();
            held.reaches(3).await;
            held.release(3);
            let [w1] = joined([w1]).await;
            assert!(the_alias(&w1), "alone: {w1:?}");
            assert!(!w3.is_finished(), "U still holds the reply to W3");
            held.release(2);
            let [w3] = joined([w3]).await;
            assert!(the_alias(&w3), "W3 at T: {w3:?}");

            // The capacity.
            let held = aliasing_into_the_copy().await;
            let (set, _cell) = copy_at(t, 1_000);
            let full = forwarding_to(&held, set, None);
            let full = DnsService::built_with(
                full.clone(),
                Settings {
                    max_resolutions: 1,
                    ..settings_of(&full)
                },
            );
            let (w1, w3, release) = up_to_the_retry(&full, &held, t).await;
            let before = tally.total(telemetry::CAPACITY_REFUSED);
            release.notify_one();
            let [w1] = joined([w1]).await;
            assert_eq!(w1.rcode(), Rcode::SERVFAIL, "capacity: {w1:?}");
            assert_eq!(held.asked(), 2, "capacity: the retry asked nothing");
            assert_eq!(tally.total(telemetry::CAPACITY_REFUSED), before + 1);
            held.release(2);
            joined([w3]).await;

            // The client.
            let held = aliasing_into_the_copy().await;
            let (set, _cell) = copy_at(t, 1_000);
            let limited = forwarding_to(&held, set, None);
            let limited = DnsService::built_with(
                limited.clone(),
                Settings {
                    rates: tadoru_core::RateLimits::new(0, Vec::new()).with_resolutions(1_000, 1),
                    ..settings_of(&limited)
                },
            );
            let (w1, w3, release) = up_to_the_retry(&limited, &held, t).await;
            release.notify_one();
            let [w1] = joined([w1]).await;
            assert_eq!(w1.rcode(), Rcode::REFUSED, "the client: {w1:?}");
            assert_eq!(held.asked(), 2, "the client: the retry asked nothing");
            held.release(2);
            joined([w3]).await;
        });
    });
}
