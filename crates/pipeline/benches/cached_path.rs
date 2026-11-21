//! `DnsService::handle` on a warm cache: a plain query for an A record that the cache holds.
//!
//! This is the path that most queries of a real server take, so it is the one a change must not
//! slow without saying so (audit finding PERF-6). The query comes in over UDP from a private
//! address, goes through the gates, the blocking test, the zones and the cache, and the answer
//! is written into the buffer. No socket, no upstream, no query log: the sender of the query log
//! is not attached, so its cost is not in the number.
//!
//! The settings are the ones of a server in the two places that this path reads. Prefetch is on,
//! with the default of `server.toml` (10 percent, 10 seconds). A Prometheus recorder is installed,
//! so each counter and histogram that the path writes costs what it costs in a server, which a
//! bench with no recorder would hide. The limit of the rate of a client is high (a million queries
//! a minute), because the default of 1000 refuses the queries of a bench that sends millions. The
//! rate table is then still read and written. The client addresses cycle all the same, so the loop
//! does not ask from one address only.
//!
//! The runtime is one thread, and each query is one `block_on`, which costs a little more than a
//! task of the real runtime would. The number is for comparing two builds, not for quoting as a
//! rate of the server. The record goes in `docs/99-reference/benchmarks.md` with the commit hash:
//!
//! ```bash
//! cargo bench -p pipeline --bench cached_path
//! ```

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use cache::{Cache, StaleLimits, TtlLimits};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, Ttl};
use pipeline::{
    DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport, Upstream,
};
use tadoru_core::{Kept, Prefetch, RateLimits, RecordSet};

/// How many names the cache holds, and so how many different queries the loop sends.
const NAMES: u32 = 1_000;
/// How many client addresses the loop cycles through.
const CLIENTS: u32 = 65_536;

/// The query for `host<n>.example.test.`, type A, class IN, with the RD bit.
fn query_of(n: u32) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [format!("host{n}"), "example".to_owned(), "test".to_owned()] {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

/// A service whose cache holds `NAMES` names, each with one A record.
fn warm() -> DnsService {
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
        ))])]));
    let mut settings = service.settings();
    settings.rates = RateLimits::new(1_000_000, Vec::new());
    settings.prefetch = Prefetch::new(10, Ttl::new(10).expect("a ttl"));
    service.reload(1, settings);
    let now = Instant::now();
    for n in 0..NAMES {
        let name = Name::from_text(&format!("host{n}.example.test.")).expect("a name");
        let record = Record::new(
            name,
            Class::IN,
            Ttl::new(3_600).expect("a ttl"),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        let set = RecordSet::new(vec![record]).expect("a set");
        assert!(cache.insert(service.cache_generation(), set, Kept::UNCHECKED, now));
    }
    service
}

fn context(client: u32) -> QueryContext {
    let [_, _, high, low] = client.to_be_bytes();
    QueryContext {
        client: PeerAddress::new(SocketAddr::from(([192, 168, high, low], 53535)))
            .expect("not mapped"),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport: Transport::Udp,
        max_udp_payload: 1232,
        received_at: Instant::now(),
        client_address: None,
        relays: Relays::PLAIN,
        gate: None,
    }
}

/// The answer to `query` must be the one A record of that name, as the bytes say: the question
/// echoed, then one record whose owner points at the question name (0xC00C), type A, class IN, a
/// four byte address, and nothing after it. Slices compared in place, so the check costs no
/// allocation.
fn check_answer(query: &[u8], out: &[u8]) {
    let question = &query[12..];
    assert_eq!(out[3] & 0x0f, 0, "the answer is NOERROR");
    assert_eq!(
        &out[4..12],
        &[0, 1, 0, 1, 0, 0, 0, 0],
        "one question, one answer, nothing else"
    );
    assert_eq!(
        &out[12..12 + question.len()],
        question,
        "the question is echoed"
    );
    let answer = &out[12 + question.len()..];
    assert_eq!(
        answer.len(),
        16,
        "one record of 16 bytes and nothing after it"
    );
    assert_eq!(
        &answer[..2],
        &[0xC0, 0x0C],
        "the owner is the name that was asked"
    );
    assert_eq!(&answer[2..6], &[0, 1, 0, 1], "type A, class IN");
    assert_eq!(
        &answer[10..],
        &[0, 4, 192, 0, 2, 1],
        "the address of the fixture"
    );
}

fn handle(c: &mut Criterion) {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let service = warm();
    let queries: Vec<Vec<u8>> = (0..NAMES).map(query_of).collect();
    let mut out = Vec::with_capacity(1232);

    // Every name is checked once before the timing, so a fixture that went wrong stops the run.
    for query in &queries {
        out.clear();
        let response = runtime.block_on(service.handle(query, context(0), &mut out));
        assert!(matches!(response, Response::Answered));
        check_answer(query, &out);
    }

    let mut next = 0_u32;
    c.bench_function("handle/cached-a-udp", |b| {
        b.iter(|| {
            next = next.wrapping_add(1);
            out.clear();
            let query = &queries[(next % NAMES) as usize];
            let future = Box::pin(service.handle(query, context(next % CLIENTS), &mut out));
            let response = runtime.block_on(future);
            assert!(matches!(response, Response::Answered));
            check_answer(query, &out);
            black_box(out.len())
        })
    });
}

criterion_group!(benches, handle);
criterion_main!(benches);
