//! The allocations of the row of the query log: a cached A answer over UDP with a query log
//! attached, and the clone of the upstream of an answer.
//!
//! The cached answer of `tests/allocations.rs` with a log attached costs that count and one block,
//! the wire bytes of the row's name, which the writer formats. The client name, the group and the
//! word of the DNSSEC state cost nothing: the names share their text, and the state is a value. A
//! gate holds the writer of the log before its open, so the writer thread does nothing while the
//! count runs, and the row waits in the queue. A send to a bounded queue allocates nothing. After
//! the count, the gate goes, and the test reads the row back, so the count is of a row that holds
//! the client name, the group and the state.
//!
//! The upstream of an answer is the destination of the step of its path that a server replied to,
//! which the helper of the pipeline takes, through an entry point of `test-support`. Taking it and
//! a clone of it allocate nothing, for an address and for a host name that a proxy reaches.
//!
//! A build with debug assertions only, because the gate of the query log and the entry point of
//! the pipeline are there only.
//!
//! `dhat` replaces the global allocator of this test binary, so the binary holds this one test,
//! for the reason `tests/allocations.rs` gives. To read the counts, run
//! `cargo test -p pipeline --test allocations_logged -- --nocapture`.

#![cfg(debug_assertions)]
// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use pipeline::{
    DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport, Upstream,
};
use query_log::gate::{Gate, Point};
use query_log::{Privacy, Retention, TelemetryStore};
use resolver::UpstreamProtocol;
use resolver::path::{Outcome, Purpose, Step};
use tadoru_core::{Destination, Kept, PeerName, Prefetch, RecordSet};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocations of `tests/allocations.rs`, which this count holds as well.
const CACHED: u64 = 9;

/// The block of the name of the row, `host.example.test.`: a copy of its wire bytes, which the
/// query path keeps and the writer formats into text, so the query path writes no text for it.
const NAME: u64 = 1;

/// `host.example.test.` type A, class IN, with the RD bit and no EDNS.
fn query() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["host", "example", "test"] {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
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

/// One step of a path, to `server`, that the server answered.
fn answered(server: Destination) -> Step {
    Step {
        server,
        protocol: UpstreamProtocol::Udp,
        zone: None,
        name: Name::from_text("host.example.test.").expect("a name"),
        qtype: RecordType::A,
        outcome: Outcome::Answer,
        queries: 1,
        elapsed: Duration::from_micros(250),
        purpose: Purpose::Answer,
    }
}

#[test]
fn the_row_of_a_cached_answer_costs_the_name_alone() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let dir = tempfile::tempdir().expect("a directory");
    let gate = Gate::hold(dir.path(), Point::BeforeOpen).expect("a gate");
    let telemetry = TelemetryStore::start(dir.path(), Retention::default());
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    assert!(
        gate.reached(Duration::from_secs(30)),
        "the writer never reached the gate"
    );
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let service = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .with_forwarding(Forwarding::to(vec![Upstream::udp([SocketAddr::from((
            [192, 0, 2, 1],
            53,
        ))])]))
        .with_query_log(telemetry.log.clone());
    let mut settings = service.settings();
    settings.prefetch = Prefetch::new(10, Ttl::new(10).expect("a ttl"));
    service.reload(tadoru_core::Revision::new(1), settings);
    let record = Record::new(
        Name::from_text("host.example.test.").expect("a name"),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let set = RecordSet::new(vec![record]).expect("a set");
    assert!(cache.insert(
        service.cache_generation(),
        set,
        Kept::UNCHECKED,
        Instant::now()
    ));
    let mut path = resolver::Path::new();
    path.record(|| {
        answered(Destination::Address(SocketAddr::from((
            [192, 0, 2, 53],
            53,
        ))))
    });
    let host = Destination::of(&PeerName::parse("dns.example.test").expect("a host"), 853);
    let mut by_name = resolver::Path::new();
    by_name.record(|| answered(host));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let query = query();
    let mut out = Vec::with_capacity(1232);
    let _profiler = dhat::Profiler::builder().testing().build();

    // The warm-up: the first query grows what every later one finds ready.
    let response = runtime.block_on(service.handle(&query, context(), &mut out));
    assert!(matches!(response, Response::Answered));
    out.clear();

    let ctx = context();
    let future = Box::pin(service.handle(&query, ctx, &mut out));
    let before = dhat::HeapStats::get();
    let response = runtime.block_on(future);
    let after = dhat::HeapStats::get();
    assert!(matches!(response, Response::Answered));
    let cached = after.total_blocks - before.total_blocks;

    // The upstream of an answer, as the pipeline takes it, and a clone of each, as a chase that
    // joins two halves makes.
    let before = dhat::HeapStats::get();
    let address = pipeline::upstream_of_for_tests(&path);
    let name = pipeline::upstream_of_for_tests(&by_name);
    let copies = (address.clone(), name.clone());
    let after = dhat::HeapStats::get();
    assert_eq!(copies, (address.clone(), name.clone()));
    let upstream = after.total_blocks - before.total_blocks;
    assert!(matches!(address, Some(Destination::Address(_))));
    assert!(matches!(name, Some(Destination::Name { .. })));

    println!("a cached answer with a log: {cached} blocks; the upstream: {upstream} blocks");
    assert_eq!(upstream, 0, "a clone of the upstream allocated");
    assert_eq!(
        cached,
        CACHED + NAME,
        "the count moved: a rise is a regression, and a fall is a gain that lowers NAME"
    );

    // At one in 2, a question that the log keeps costs as above, and one that it counts costs no
    // block more than the answer: a count holds no name and no client. Two questions first, as the
    // warm-up of the reload.
    let mut sampled = service.settings();
    sampled.sample = query_log::OneIn::of(2);
    service.reload(tadoru_core::Revision::new(2), sampled);
    for _ in 0..2 {
        runtime.block_on(service.handle(&query, context(), &mut out));
        out.clear();
    }
    let mut blocks = || {
        let future = Box::pin(service.handle(&query, context(), &mut out));
        let before = dhat::HeapStats::get();
        let response = runtime.block_on(future);
        let after = dhat::HeapStats::get();
        assert!(matches!(response, Response::Answered));
        out.clear();
        after.total_blocks - before.total_blocks
    };
    let (kept, counted) = (blocks(), blocks());
    println!("at one in 2: a kept question {kept} blocks, a counted one {counted}");
    assert_eq!(
        (kept, counted),
        (CACHED + NAME, CACHED),
        "the count of a sampled question moved"
    );

    // The row that the count made holds the client name, the group and the state.
    drop(_profiler);
    gate.release();
    let stop = Instant::now() + Duration::from_secs(30);
    let rows = loop {
        let rows = telemetry
            .store
            .reader()
            .and_then(|reader| reader.between(i64::MIN, i64::MAX, None, 10))
            .map(|answered| answered.rows)
            .unwrap_or_default();
        if rows.len() >= 2 {
            break rows;
        }
        assert!(Instant::now() < stop, "the rows were not written in 30 s");
        std::thread::sleep(Duration::from_millis(10));
    };
    let row = &rows[0];
    assert_eq!(row.client_name.as_deref(), Some("default"));
    assert_eq!(row.client_group.as_deref(), Some("default"));
    assert_eq!(row.name.as_deref(), Some("host.example.test."));
    assert_eq!(row.dnssec.as_deref(), Some("unchecked"));
}
