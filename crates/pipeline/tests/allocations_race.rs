//! The allocations of a cache miss that a forward races over two upstreams.
//!
//! A race costs a few blocks of its own: the queue of the replies that wait, one box for each
//! reply that is judged, and the paths and failures of those that did not go out. Each of the
//! four ends of a race here takes other blocks, so each has a budget: the first reply passes, a
//! later one passes, none passes and the first goes out, and a validating forward whose first
//! reply is Secure. A box that every candidate pays, or a list that grows where it stayed empty,
//! moves a count. A block more is a regression, and a block less lowers the number in the same
//! commit. The keys of the validating case are in the chain cache by then, so its count is of a
//! judgement that asks nothing.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test, for
//! the reason `tests/allocations.rs` gives. The counts hold every thread, so the two upstreams run
//! on threads of their own that allocate nothing: each reply is made before the count and copied
//! into a buffer on the stack. The recorder of the metrics and the subscriber of the log allocate
//! nothing either. They say which end the race came to, so a count is never of another path than
//! the one it is named for.
//!
//! Every run has a service of its own, whose cache is empty. Two questions go before the counted
//! one, because an upstream with no latency sample is asked alone, and a race needs two with one.
//! They ask the counted name for other types. The cache and the single flight split their names
//! over shards by a seeded hash, and the first name of a shard makes its table, so another name
//! would make the count depend on the seed.
//!
//! To read the counts, run `cargo test -p pipeline --test allocations_race -- --nocapture`.

// The signed zones of the validating case are in a build with debug assertions in this workspace,
// and a budget of an optimised build is another number.
#![cfg(debug_assertions)]
// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};
use pipeline::{
    Concurrency, DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport,
    Upstream,
};
use resolver::testing::Signed;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// How often each case runs. The count of a case is the one that most of its runs give: a machine
/// under load can hold a reply back until the race stands elsewhere, which moves the count of that
/// run by a block or two.
const RUNS: usize = 9;

/// How long each upstream waits before each reply. The second waits longer, so the first one is
/// always first. The first waits too, so no reply is there before both exchanges are out, which
/// takes other blocks.
const WAITS: [Duration; 2] = [Duration::from_millis(5), Duration::from_millis(40)];

const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const PRIVATE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

/// The questions that finished a race, by outcome, and the lines at WARN.
static FIRST: Count = Count::new();
static LATER_ONE: Count = Count::new();
static NONE: Count = Count::new();
static WARNINGS: Count = Count::new();

/// Whether the runtime of the question has nothing to run, so it turns its I/O driver.
static PARKED: AtomicBool = AtomicBool::new(false);

/// Wait on a thread of the blocking pool until the runtime is parked, for some seconds at most.
///
/// The judgement of a signed reply runs on that pool, and it can end before the question waits for it
/// or after that. The two orders have two counts. tokio keeps each closed socket in a list until the
/// next turn of its I/O driver, which takes the list. Where the question waits first, the runtime parks
/// and the driver turns, so the socket of the loser pays for a new list. Where the judgement ends
/// first, no turn comes, and the count is one block less. A machine with much to do gives either order,
/// so this holds the first one.
fn wait_for_the_question() {
    let limit = Instant::now() + Duration::from_secs(5);
    while !PARKED.load(Ordering::SeqCst) && Instant::now() < limit {
        std::thread::sleep(Duration::from_micros(50));
    }
}

/// A counter in a static, which `metrics` takes with no allocation.
struct Count(AtomicU64);

impl Count {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn take(&self) -> u64 {
        self.0.swap(0, Ordering::SeqCst)
    }

    fn add(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Counts `dns_forward_races_total` by its outcome, and drops every other measurement. The judgement
/// counts each signature that it checked, so that counter is where the test holds it.
struct Races([metrics::Counter; 3]);

/// The counter that `metrics` holds of one [`Count`].
struct Of(&'static Count);

impl metrics::CounterFn for Of {
    fn increment(&self, value: u64) {
        self.0.0.fetch_add(value, Ordering::SeqCst);
    }

    fn absolute(&self, value: u64) {
        self.0.0.store(value, Ordering::SeqCst);
    }
}

impl metrics::Recorder for Races {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        if key.name() == "dns_dnssec_crypto_calls_total" {
            wait_for_the_question();
        }
        if key.name() != "dns_forward_races_total" {
            return metrics::Counter::noop();
        }
        let at = match key.labels().next().map(metrics::Label::value) {
            Some("first") => 0,
            Some("later") => 1,
            Some("none") => 2,
            other => panic!("an outcome that this test does not know: {other:?}"),
        };
        self.0[at].clone()
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Counts the lines at WARN and above, and writes none.
struct Warnings;

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {
        WARNINGS.add();
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The question of `name` and `qtype`, with the RD and AD bits and no EDNS. AD asks a server that
/// validates to say so.
fn query(name: &str, qtype: RecordType) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|label| !label.is_empty()) {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    bytes
}

fn context() -> QueryContext {
    QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).expect("not mapped"),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    )
}

/// The record of `NAME` with `rdata`.
fn record(rdata: RData<'static>) -> Record<'static> {
    Record::new(
        Name::from_text(NAME).expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a ttl"),
        rdata,
    )
}

/// The question section of a query and the whole reply to it.
type Scripted = (Vec<u8>, Vec<u8>);

/// The reply to the question of `name` and `qtype`, with `answers`.
fn scripted(name: &str, qtype: RecordType, answers: Vec<Record<'static>>) -> Scripted {
    let query = query(name, qtype);
    let mut reply =
        Message::response_to(&Message::parse(&query).expect("a query"), 1232).into_owned();
    reply.answers = answers;
    let mut out = Vec::new();
    reply.write(&mut out).expect("a reply");
    (query[12..].to_vec(), out)
}

/// An upstream on a thread of its own, which allocates nothing while it serves.
struct Server {
    upstream: Upstream,
    /// How often it got the counted question.
    heard: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

/// A server that sends each reply of `script` `delay` after its question. The counted question is
/// the first of `script`. A question that the script does not hold gets no reply.
fn serve(script: Vec<Scripted>, delay: Duration) -> Server {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("a timeout");
    let upstream = Upstream::udp([socket.local_addr().expect("an address")]);
    let (heard, stop) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let (counted, stopped) = (Arc::clone(&heard), Arc::clone(&stop));
    let thread = std::thread::spawn(move || {
        let mut query = [0u8; 4096];
        let mut reply = [0u8; 4096];
        while !stopped.load(Ordering::SeqCst) {
            let Ok((len, from)) = socket.recv_from(&mut query) else {
                continue;
            };
            let asked = &query[..len];
            let found = script.iter().enumerate().find(|(_, (question, _))| {
                asked
                    .get(12..12 + question.len())
                    .is_some_and(|section| section.eq_ignore_ascii_case(question))
            });
            let Some((at, (question, bytes))) = found else {
                continue;
            };
            if at == 0 {
                counted.fetch_add(1, Ordering::SeqCst);
            }
            // The ID and the case of the name are the ones of the query.
            reply[..bytes.len()].copy_from_slice(bytes);
            reply[..2].copy_from_slice(&asked[..2]);
            reply[12..12 + question.len()].copy_from_slice(&asked[12..12 + question.len()]);
            std::thread::sleep(delay);
            let _ = socket.send_to(&reply[..bytes.len()], from);
        }
    });
    Server {
        upstream,
        heard,
        stop,
        thread,
    }
}

/// One end of a race, and what each of its runs must show.
struct Case {
    how: &'static str,
    /// The address of each upstream for the counted name.
    replies: [Ipv4Addr; 2],
    /// Whether the zones are signed and the forward validates them.
    signed: bool,
    outcome: &'static Count,
    /// The lines at WARN, one for each reply that rebinding protection refused.
    refused: u64,
    answer: Option<Ipv4Addr>,
    /// The blocks that one question takes. A task that lowers the count lowers this number, and no
    /// commit raises it without saying why.
    budget: u64,
}

/// The name that each run asks: for its address in the counted question, and for the types of
/// `BEFORE` in the two that go before it.
const NAME: &str = "www.example.";
const BEFORE: [RecordType; 2] = [RecordType::AAAA, RecordType::PTR];

/// The replies of the upstream at `at` in `case`.
fn script(case: &Case, [root, example]: &[Signed; 2], at: usize) -> Vec<Scripted> {
    let host = Name::from_text("host.example.").expect("a name");
    let mut script: Vec<Scripted> = [
        (RecordType::A, RData::A(case.replies[at])),
        (
            BEFORE[0],
            RData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ),
        (BEFORE[1], RData::Ptr(host)),
    ]
    .into_iter()
    .map(|(qtype, rdata)| {
        let records = match case.signed {
            true => example.sign(vec![record(rdata)]),
            false => vec![record(rdata)],
        };
        scripted(NAME, qtype, records)
    })
    .collect();
    script.extend([
        scripted(".", RecordType::DNSKEY, root.key_set()),
        scripted("example.", RecordType::DS, root.sign(vec![example.ds()])),
        scripted("example.", RecordType::DNSKEY, example.key_set()),
    ]);
    script
}

/// A service with an empty cache that races over `upstreams`.
fn service(upstreams: Vec<Upstream>, case: &Case, root: &Signed) -> DnsService {
    let service = DnsService::new().with_cache(Arc::new(cache::Cache::new(
        cache::TtlLimits::default(),
        cache::StaleLimits::OFF,
        cache::Cache::DEFAULT_BYTES,
    )));
    let mut settings = service.settings();
    settings.forwarding = Forwarding {
        concurrency: Concurrency::Two,
        ..Forwarding::to(upstreams)
    };
    settings.rebinding = tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new());
    settings.dnssec = case.signed.then(|| {
        let clock =
            tadoru_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), Duration::ZERO);
        clock.witness();
        Arc::new(resolver::Validator {
            anchors: Arc::new(resolver::Anchors::new(root.anchor())),
            chain: Arc::new(resolver::Chain::default()),
            clock: Arc::new(clock),
            grace_names: Vec::new(),
            negative: Arc::default(),
            support: resolver::Support::default(),
            failure_ttl: Duration::from_secs(60),
            aggressive: true,
        })
    });
    service.reload(tadoru_core::Revision::new(1), settings);
    service
}

/// The blocks and bytes that the counted question of one run of `case` takes, after the run showed
/// that it is the case.
fn run(case: &Case, servers: &[Server; 2], root: &Signed) -> (u64, u64) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .on_thread_park(|| PARKED.store(true, Ordering::SeqCst))
        .on_thread_unpark(|| PARKED.store(false, Ordering::SeqCst))
        .build()
        .expect("a runtime");
    let upstreams = servers.iter().map(|server| server.upstream.clone());
    let service = service(upstreams.collect(), case, root);
    let mut out = Vec::with_capacity(1232);
    for qtype in BEFORE {
        let query = query(NAME, qtype);
        let response = runtime.block_on(service.handle(&query, context(), &mut out));
        assert!(matches!(response, Response::Answered));
        let reply = Message::parse(&out).expect("the answer parses");
        assert_eq!(reply.answers.len(), 1, "{}: {qtype:?}", case.how);
        out.clear();
    }
    for count in [&FIRST, &LATER_ONE, &NONE, &WARNINGS] {
        count.take();
    }
    for server in servers {
        server.heard.store(0, Ordering::SeqCst);
    }

    let query = query(NAME, RecordType::A);
    let future = Box::pin(service.handle(&query, context(), &mut out));
    let before = dhat::HeapStats::get();
    let response = runtime.block_on(future);
    let after = dhat::HeapStats::get();

    assert!(matches!(response, Response::Answered));
    // The thread of the slow server can be behind the answer of the fast one.
    let limit = Instant::now() + Duration::from_secs(5);
    while servers[1].heard.load(Ordering::SeqCst) == 0 && Instant::now() < limit {
        std::thread::sleep(Duration::from_millis(1));
    }
    let heard = [0, 1].map(|at: usize| servers[at].heard.load(Ordering::SeqCst));
    assert_eq!(heard, [1, 1], "{}: both upstreams heard it once", case.how);
    assert_eq!(case.outcome.take(), 1, "{}: the outcome", case.how);
    let others = [&FIRST, &LATER_ONE, &NONE].map(Count::take);
    assert_eq!(others, [0, 0, 0], "{}: no other outcome", case.how);
    assert_eq!(WARNINGS.take(), case.refused, "{}: refusals", case.how);
    let reply = Message::parse(&out).expect("the answer parses");
    let rcode = match case.answer {
        Some(_) => Rcode::NOERROR,
        None => Rcode::SERVFAIL,
    };
    assert_eq!(reply.rcode(), rcode, "{}", case.how);
    assert_eq!(
        reply.answers.first().map(|answer| answer.rdata.clone()),
        case.answer.map(RData::A),
        "{}",
        case.how
    );
    assert_eq!(reply.flags.authentic_data(), case.signed, "{}", case.how);
    (
        after.total_blocks - before.total_blocks,
        after.total_bytes - before.total_bytes,
    )
}

#[test]
fn a_race_of_two_upstreams_stays_within_its_budgets() {
    let recorder = Races([&FIRST, &LATER_ONE, &NONE].map(|count| {
        let counter: Arc<Of> = Arc::new(Of(count));
        metrics::Counter::from_arc(counter)
    }));
    assert!(metrics::set_global_recorder(recorder).is_ok());
    tracing::subscriber::set_global_default(Warnings).expect("the one subscriber");
    let zones = [".", "example"].map(Signed::around_now);
    let cases = [
        Case {
            how: "the first reply passes",
            replies: [PUBLIC, OTHER],
            signed: false,
            outcome: &FIRST,
            refused: 0,
            answer: Some(PUBLIC),
            budget: 117,
        },
        Case {
            how: "a later reply passes",
            replies: [PRIVATE, PUBLIC],
            signed: false,
            outcome: &LATER_ONE,
            refused: 1,
            answer: Some(PUBLIC),
            budget: 147,
        },
        Case {
            how: "no reply passes",
            replies: [PRIVATE, PRIVATE],
            signed: false,
            outcome: &NONE,
            refused: 2,
            answer: None,
            budget: 139,
        },
        Case {
            how: "the first reply is Secure",
            replies: [PUBLIC, OTHER],
            signed: true,
            outcome: &FIRST,
            refused: 0,
            answer: Some(PUBLIC),
            budget: 227,
        },
    ];
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut moved = Vec::new();
    for case in &cases {
        let servers = [
            serve(script(case, &zones, 0), WAITS[0]),
            serve(script(case, &zones, 1), WAITS[1]),
        ];
        let counts: Vec<_> = (0..RUNS).map(|_| run(case, &servers, &zones[0])).collect();
        for server in servers {
            server.stop.store(true, Ordering::SeqCst);
            server.thread.join().expect("the server thread ends");
        }
        let blocks: Vec<u64> = counts.iter().map(|(blocks, _)| *blocks).collect();
        println!("{}: blocks and bytes of each run {counts:?}", case.how);
        let within = blocks.iter().filter(|blocks| **blocks == case.budget);
        if within.count() <= RUNS / 2 {
            moved.push((case.how, case.budget, blocks));
        }
    }
    assert!(
        moved.is_empty(),
        "a count moved: a rise is a regression, and a fall is a gain that lowers the budget: \
         {moved:?}"
    );
}
