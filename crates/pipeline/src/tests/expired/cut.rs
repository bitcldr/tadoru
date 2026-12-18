//! The flights of an alias whose target is past a cut of a copy, on a route that validates: the
//! exit of the alias and the route of its chain of trust read the cell.

use super::flights::{Held, ask_edns_at, moved};
use super::*;
use resolver::testing::Signed;

type Table = std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>;

/// The fixture of the tests of a cut.
pub(super) struct Cut {
    pub(super) service: DnsService,
    /// U, the ordinary route.
    pub(super) held: Held,
    /// The questions that F, the server of the forward past the cut, heard.
    pub(super) forward: Arc<Mutex<Vec<(String, RecordType)>>>,
    /// The questions that U heard, those it does not hold among them.
    pub(super) upstream: Arc<Mutex<Vec<(String, RecordType)>>>,
}

/// What U answers for `alias.example.`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Says {
    /// A CNAME to `www.lab.copy.test.`, NXDOMAIN and an SOA, as a resolver that cannot see the
    /// forward answers.
    Denial,
    /// The CNAME and the A of `www.lab.copy.test.` under a tampered signature. The exit cuts the A,
    /// because F owns that name.
    Tampered,
}

fn key(name: &str, rtype: RecordType) -> (String, RecordType) {
    (name.to_owned(), rtype)
}

/// A service whose ordinary route is U, with a validator, and whose `[[forward]]` of
/// `lab.copy.test` is F, beside the zones `set`. The check of rebinding is off.
async fn cut(set: Zones, says: Says) -> Cut {
    cut_with(set, says, false).await
}

/// [`cut`] with the check of rebinding on or off, as `rebinding` says. Where it is on, F holds
/// `rebind_protection = true`, so its answers meet the check too. U also answers
/// `other.example.` with an address, and `home.example.` with a CNAME to `www.home.test.`, a name
/// of the primary `home.test`, and an address of that name, each answered at once. The address of a
/// name of a zone of this server is unsigned: the chain reads Insecure there.
pub(super) async fn cut_with(set: Zones, says: Says, rebinding: bool) -> Cut {
    let root = Signed::around_now(".");
    let example = Signed::around_now("example");
    let lab = Signed::around_now("lab.copy.test");
    let mut upstream: Table = Table::new();
    upstream.insert(key(".", RecordType::DNSKEY), root.key_set());
    upstream.insert(
        key("example.", RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    upstream.insert(key("example.", RecordType::DNSKEY), example.key_set());
    let mut alias_answer = example.sign(vec![alias("alias.example", "www.lab.copy.test")]);
    if says == Says::Tampered {
        let mut address = lab.sign(vec![address_of("www.lab.copy.test", [192, 0, 2, 66])]);
        address[0].rdata = RData::A([192, 0, 2, 99].into());
        alias_answer.extend(address);
    }
    upstream.insert(key("alias.example.", RecordType::A), alias_answer);
    upstream.insert(
        key("other.example.", RecordType::A),
        example.sign(vec![address_of("other.example", [192, 0, 2, 5])]),
    );
    upstream.insert(
        key("home.example.", RecordType::A),
        example
            .sign(vec![alias("home.example", "www.home.test")])
            .into_iter()
            .chain([address_of("www.home.test", [192, 0, 2, 91])])
            .collect(),
    );
    let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let heard = Arc::clone(&log);
    let held = Held::replying(move |bytes| {
        let mut out = scripted_reply(&upstream, &[], &log, bytes)?;
        if says == Says::Denial && super::flights::asks_the_held_name(bytes) {
            let mut reply = Message::parse(&out).ok()?.into_owned();
            reply.set_rcode(Rcode::NXDOMAIN);
            reply.authorities.push(Record::new(
                Name::from_text("test.").unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(dns_proto::Soa {
                    mname: Name::from_text("a.nic.test.").unwrap(),
                    rname: Name::from_text("admin.nic.test.").unwrap(),
                    serial: dns_proto::Serial::new(1),
                    refresh: 3_600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 300,
                }),
            ));
            out.clear();
            reply.write(&mut out).unwrap();
        }
        Some(out)
    })
    .await;
    let mut past: Table = Table::new();
    past.insert(key("lab.copy.test.", RecordType::DNSKEY), lab.key_set());
    let www = address_of("www.lab.copy.test", [192, 0, 2, 77]);
    past.insert(
        key("www.lab.copy.test.", RecordType::A),
        match says {
            Says::Denial => vec![www],
            Says::Tampered => lab.sign(vec![www]),
        },
    );
    let (forward_at, forward) = forward_server(past).await;
    let to_f = tadoru_core::Forward::new(
        Name::from_text("lab.copy.test").unwrap(),
        tadoru_core::Forwarder::Plain(forward_at),
        Vec::new(),
        tadoru_core::Dnssec::default(),
        rebinding,
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![held.upstream.clone()]),
        forwards: tadoru_core::Forwards::of(vec![to_f]),
        dnssec: Some(validating(root.anchor())),
        zones: Arc::new(set),
        rebinding: crate::tests::rebinding(rebinding),
        recursion: everybody(),
        ..settings()
    });
    Cut {
        service,
        held,
        forward,
        upstream: heard,
    }
}

/// F, the server of the forward past the cut: the records of `table` by lower-case name and type,
/// and NOERROR with no record and the SOA of `lab.copy.test` for any other question, with AA set.
/// It writes each question that it hears to the log that it gives back.
async fn forward_server(table: Table) -> (SocketAddr, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone();
            let at = key(&question.name.to_string().to_lowercase(), question.qtype);
            log.lock().unwrap().push(at.clone());
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            match table.get(&at) {
                Some(records) => reply.answers = records.clone(),
                None => reply.authorities.push(soa_of("lab.copy.test.")),
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// An SOA record of `apex`.
fn soa_of(apex: &str) -> Record<'static> {
    Record::new(
        Name::from_text(apex).unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text(&format!("ns.{apex}")).unwrap(),
            rname: Name::from_text(&format!("admin.{apex}")).unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 3_600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// [`zones`] with `copy.test` a copy whose cell is at `cell`, seconds from `t`.
fn copy_at(t: SystemTime, cell: i64) -> (Zones, CopyDeadline) {
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], Stop::Expired);
    let cell_of = cells.into_iter().next().unwrap();
    cell_of.set(moved(t, cell));
    (set, cell_of)
}

impl Cut {
    /// How many times F heard the question of `rtype` for `name`.
    pub(super) fn heard(&self, name: &str, rtype: RecordType) -> usize {
        let wanted = key(name, rtype);
        self.forward
            .lock()
            .unwrap()
            .iter()
            .filter(|asked| **asked == wanted)
            .count()
    }

    pub(super) fn ask(&self, clock: Clock) -> tokio::task::JoinHandle<Message<'static>> {
        ask_edns_at(&self.service, "alias.example", clock)
    }
}

/// The question of `name`, type A, as a test holds its retry.
pub(super) fn question_of(name: &str) -> Question<'static> {
    Question {
        name: Name::from_text(name).unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// The query of `name`, type A with EDNS, at `clock`, on the thread that polls it: the hold of a
/// retry is local to its thread.
pub(super) async fn ask_here(service: &DnsService, name: &str, clock: Clock) -> Message<'static> {
    let query = query_with_edns(&wire_of(name), RecordType::A, 1232);
    let mut out = Vec::new();
    let outcome = service
        .handle_at(&query, context(Transport::Udp), &mut out, &clock)
        .await;
    assert_eq!(outcome, Response::Answered);
    Message::parse(&out).unwrap().into_owned()
}

/// Whether `message` is the answer through the exit: NOERROR with the alias of U and the address
/// that F gives.
pub(super) fn through_the_exit(message: &Message<'_>) -> bool {
    message.rcode() == Rcode::NOERROR
        && message
            .answers
            .iter()
            .any(|record| record.rdata == RData::A([192, 0, 2, 77].into()))
}

/// The exit of an alias across a deadline, with a cut and a validator. `copy.test` holds
/// a cut at `lab.copy.test`, and a forward past it goes to the counting server F. U, on the
/// ordinary route that validates, answers `alias.example.` with a CNAME to `www.lab.copy.test.`,
/// NXDOMAIN and an SOA, as a resolver that cannot see the forward does. The check of rebinding is
/// off, so only the exit decides, and F answers the target with an address.
///
/// - Across an expiry: the cell is at T + 1,000 s. The leader W2 has the clock T + 2,000 s, so its
///   flight reads no exit and keeps the denial, and W2 gets SERVFAIL. W1, at T, joins work judged
///   expired. The answer is touched, so W1 takes its retry, finds the exit, and gets the address of
///   F, which hears one question.
/// - Across an extension: the cell is at T - 60 s. The leader W1 has T, and while U holds, the cell
///   moves to T + 1,000 s, so the flight finds the exit, and W1 gets the address of F. W2 has the
///   clock T + 2,000 s. The answer is touched, so W2 takes its retry and gets SERVFAIL.
/// - The cache: after each case, a query at T gets the address of F, and U hears the question
///   again. The denial was stored nowhere.
/// - The baseline, a published stop: the read past the cut marks the flight of W1. W2 joins it,
///   reads its touched answer and takes its retry, which the test holds and frees. Both get
///   SERVFAIL, U hears two questions, and F hears none.
///
/// Breaks: let a waiter take a touched answer, and W1 gets the SERVFAIL of W2 in the first case,
/// and in the baseline W2 takes no retry within 5 s. Store a touched answer, and the later query
/// asks U nothing.
#[tokio::test]
async fn the_exit_of_an_alias_past_a_cut_reads_the_cell_at_each_clock() {
    let t = SystemTime::now();
    let address = "www.lab.copy.test.";

    // Across an expiry.
    let (set, _cell) = copy_at(t, 1_000);
    let fixture = cut(set, Says::Denial).await;
    let w2 = fixture.ask(Clock::fixed(moved(t, 2_000)));
    fixture.held.reaches(1).await;
    let w1 = fixture.ask(Clock::fixed(t));
    settle().await;
    fixture.held.release(1);
    fixture.held.reaches(2).await;
    fixture.held.release(2);
    let [w2, w1] = joined([w2, w1]).await;
    assert_eq!(
        w2.rcode(),
        Rcode::SERVFAIL,
        "expiry: the leader past the cell"
    );
    assert!(through_the_exit(&w1), "expiry: the waiter at T: {w1:?}");
    assert_eq!(fixture.heard(address, RecordType::A), 1, "expiry: F");
    fixture.held.release(3);
    let [later] = joined([fixture.ask(Clock::fixed(t))]).await;
    assert!(through_the_exit(&later), "expiry, the cache: {later:?}");
    assert_eq!(
        fixture.held.asked(),
        3,
        "expiry: the denial was stored nowhere"
    );

    // Across an extension.
    let (set, cell) = copy_at(t, -60);
    let fixture = cut(set, Says::Denial).await;
    let w1 = fixture.ask(Clock::fixed(t));
    fixture.held.reaches(1).await;
    let w2 = fixture.ask(Clock::fixed(moved(t, 2_000)));
    settle().await;
    cell.set(moved(t, 1_000));
    fixture.held.release(1);
    fixture.held.reaches(2).await;
    fixture.held.release(2);
    let [w1, w2] = joined([w1, w2]).await;
    assert!(through_the_exit(&w1), "extension: the leader at T: {w1:?}");
    assert_eq!(
        w2.rcode(),
        Rcode::SERVFAIL,
        "extension: the waiter past the cell"
    );
    fixture.held.release(3);
    let [later] = joined([fixture.ask(Clock::fixed(t))]).await;
    assert!(through_the_exit(&later), "extension, the cache: {later:?}");
    assert_eq!(
        fixture.held.asked(),
        3,
        "extension: nothing touched was stored"
    );

    // The baseline: a published stop.
    let (set, _) = stopped_as(&zones(), &[expired("copy.test")], Stop::Published);
    let fixture = cut(set, Says::Denial).await;
    let w1 = fixture.ask(Clock::fixed(t));
    fixture.held.reaches(1).await;
    let (retried, release) = crate::tests::hold_retry(question_of("alias.example."));
    let mut w2 = std::pin::pin!(ask_here(
        &fixture.service,
        "alias.example",
        Clock::fixed(moved(t, 2_000))
    ));
    let early = tokio::time::timeout(Duration::from_millis(200), &mut w2).await;
    assert!(early.is_err(), "baseline: W2 waits on the flight of W1");
    fixture.held.release(1);
    let retry = async {
        retried.notified().await;
        release.notify_one();
        fixture.held.reaches(2).await;
        fixture.held.release(2);
    };
    let (w2, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(w2, retry) })
        .await
        .expect("baseline: W2 retried within 5 s, as a waiter on touched work");
    let [w1] = joined([w1]).await;
    assert_eq!(w1.rcode(), Rcode::SERVFAIL, "baseline: W1");
    assert_eq!(w2.rcode(), Rcode::SERVFAIL, "baseline: W2");
    assert_eq!(fixture.held.asked(), 2, "baseline: U");
    assert_eq!(
        fixture.forward.lock().unwrap().len(),
        0,
        "baseline: F heard nothing"
    );
}

/// A published stop of the copy, then its recovery. U answers `alias.example.` with the
/// CNAME to `www.lab.copy.test.`, NXDOMAIN and an SOA. Under the stop, the copy holds no cut, so the
/// alias has no exit: the query gets SERVFAIL, and F hears nothing. The flight met a published
/// stop past the cut, so it stored nothing. A check publishes the copy again, fresh, through
/// `reload_zones`, and the cache generation still moves for a secondary. The same query then asks U
/// again, finds the exit, and gets the address of F, which hears one question. Break: drop the
/// check of `stops_moved` in `reload_zones`, and the generation stays.
#[tokio::test]
async fn an_answer_stored_under_a_stop_is_not_read_after_its_recovery() {
    let t = SystemTime::now();
    let before = secondaries(&zones(), &["copy.test"]);
    let (set, _) = stopped_as(&before, &[expired("copy.test")], Stop::Published);
    let fixture = cut(set, Says::Denial).await;
    fixture.held.release(1);
    let [stopped] = joined([fixture.ask(Clock::fixed(t))]).await;
    assert_eq!(
        stopped.rcode(),
        Rcode::SERVFAIL,
        "under the stop: {stopped:?}"
    );
    assert_eq!(fixture.forward.lock().unwrap().len(), 0, "F heard nothing");
    let generation = fixture.service.cache_generation();
    let (lifted, _cell) = recovered(&before, "copy.test");
    fixture.service.reload_zones(lifted, None);
    assert_ne!(
        fixture.service.cache_generation(),
        generation,
        "the recovery moves the generation"
    );
    fixture.held.release(2);
    let [lifted] = joined([fixture.ask(Clock::new())]).await;
    assert_eq!(fixture.held.asked(), 2, "the stored denial is not read");
    assert!(through_the_exit(&lifted), "after the recovery: {lifted:?}");
    assert_eq!(fixture.heard("www.lab.copy.test.", RecordType::A), 1, "F");
}

/// One clock across the blocking steps of a chase. A query of `alias.example.` on routes that
/// validate, so the chain of the chase runs its steps on the blocking pool and reads the chain store
/// of each zone there, past the cut of a copy. The clock of the query counts each read of the wall
/// on any thread: the clones and the flights carry one count. Each step notes the moment of its
/// clock.
///
/// - The denial: the chase crosses the cut into the forward F. The query reads the wall once, and
///   each step takes the moment of the query.
/// - The whole answer: U gives the CNAME and a tampered A of `www.lab.copy.test.`, a name that F
///   owns. The exit cuts the A and asks F, and the steps of the validation of the answer of F read
///   the cell past the cut. The query reads the wall once, and each step takes the moment of the
///   query. The answer of F is touched, so it is stored nowhere: the same query asks U and F
///   again.
///
/// Breaks: make a new clock in the step, and the steps take another moment, and the answer is
/// stored. Derive `Clone` in place of the one written by hand, and the touch of the step is lost,
/// so the answer is stored.
#[tokio::test]
async fn one_query_reads_the_clock_once_across_its_blocking_steps() {
    let t = SystemTime::now();
    for says in [Says::Denial, Says::Tampered] {
        let (set, _cell) = copy_at(t, 1_000);
        let fixture = cut(set, says).await;
        let chain = {
            let policy = fixture.service.inner.policy.load();
            let forwarder = policy.forwarder.as_ref().expect("the ordinary route");
            let validator = forwarder.validator.as_ref().expect("a validator");
            Arc::clone(&validator.chain)
        };
        crate::tests::take_step_clocks(&chain);
        fixture.held.release(1);
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let clock = Clock::of_wall(crate::stop::Wall::Counted {
            reads: Arc::clone(&reads),
            ahead: Duration::ZERO,
        });
        let moment = clock.moment_of();
        let [message] = joined([fixture.ask(clock)]).await;
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "{says:?}: one read of the wall"
        );
        let steps = crate::tests::take_step_clocks(&chain);
        assert!(!steps.is_empty(), "{says:?}: the chase took its steps");
        assert!(
            steps.iter().all(|step| *step == moment),
            "{says:?}: each step takes the moment of the query"
        );
        match says {
            Says::Denial => {
                assert!(through_the_exit(&message), "{message:?}");
                assert_eq!(fixture.heard("www.lab.copy.test.", RecordType::A), 1);
            }
            Says::Tampered => {
                assert!(through_the_exit(&message), "{message:?}");
                assert_eq!(fixture.heard("www.lab.copy.test.", RecordType::A), 1);
                fixture.held.release(2);
                joined([fixture.ask(Clock::new())]).await;
                assert_eq!(fixture.held.asked(), 2, "the half of U is stored nowhere");
                assert_eq!(
                    fixture.heard("www.lab.copy.test.", RecordType::A),
                    2,
                    "the touched answer of F is stored nowhere"
                );
            }
        }
    }
}
