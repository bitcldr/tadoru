//! `DnsService::handle` on a warm cache: a plain query for an A record that the cache holds.
//!
//! This is the path that most queries of a real server take, so it is the one a change must not
//! slow without saying so. The query comes in over UDP from a private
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
//! rate of the server.
//!
//! Two more cases cost what a transport adds. `handle/cached-a-udp-clone` clones the service for
//! each query and drops the clone after it, as the UDP worker does for each datagram.
//! `handle/cached-a-udp-4-threads` runs four threads over one shared service, each with a runtime
//! of its own and a range of client addresses of its own, and each cloning the service for each
//! query. Each thread builds its runtime before the timed part. Once every thread is ready, the
//! clock starts, then a second gate lets them all run, and the time runs to the end of the last
//! one. The four threads run exactly the number of queries that
//! the bench asks for, so the time of one is the time of four over four cores, where the machine
//! has them. That is the case where a lock or a count that every query writes shows.
//!
//! `handle/cached-a-udp-routes` is the first case under the routes of a home server: the zones that
//! this build serves with `local_zones` on, two forwards (`home.lan` and `168.192.in-addr.arpa`)
//! and one stub (`ad.corp`). Its names are `host<n>.example.com`, which no zone, forward or stub
//! covers, so each query walks every suffix of its name, finds no route there, and takes the
//! ordinary route to the warm cache. The names of the other cases sit under the zone `test` of
//! this build, which answers them NXDOMAIN under these routes.
//!
//! `handle/zone-a-udp` answers `host<n>.example.test` from a zone that this server holds, and one
//! that is not signed: the path through `answer_in_zone_from`. `handle/zone-signed-a-udp-do` asks the
//! same of a signed zone with DO set, so each answer carries its signature, and
//! `handle/zone-signed-missing-udp-do` asks for a name that the zone does not hold, so each answer
//! carries the SOA, two NSEC records and their signatures. `handle/zone-signed-missing-nsec3-udp-do`
//! asks the same of a zone with NSEC3: up to three records, and four hashes for each answer.
//! `handle/zone-copied-missing-nsec3-150-udp-do` and `handle/zone-copied-missing-nsec3-150-salted-udp-do`
//! ask it of the copy of a zone that another server signs, by the most iterations that a copy can have,
//! with no salt and with the longest one.
//!
//! The numbers go in the benchmark record with the commit hash:
//!
//! ```bash
//! cargo bench -p pipeline --bench cached_path
//! ```

// A benchmark panics where a program would answer, the same as a test.
#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use cache::{Cache, StaleLimits, TtlLimits};
use criterion::{Criterion, criterion_group, criterion_main};
use dns_proto::{Class, Name, RData, Record, Ttl};
use pipeline::{
    DnsService, Forwarding, PeerAddress, QueryContext, Relays, Response, Transport, Upstream,
};
use tadoru_core::{Kept, Prefetch, RateLimits, RecordSet};

#[path = "../tests/support/signed_zone.rs"]
mod signed_zone;

/// How many names the cache holds, and so how many different queries the loop sends.
const NAMES: u32 = 1_000;
/// How many client addresses the loop cycles through.
const CLIENTS: u32 = 65_536;
/// How many threads the case of many threads runs, each over its own quarter of the clients.
const WORKERS: u32 = 4;

/// The query for `host<n>.example.<top>.`, type A, class IN, with the RD bit.
fn query_of(n: u32, top: &str) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [format!("host{n}"), "example".to_owned(), top.to_owned()] {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

/// A service whose cache holds `NAMES` names under `example.<top>`, each with one A record, under
/// the settings that `routes` makes of the settings of a plain service.
fn warm(top: &str, routes: impl FnOnce(&mut pipeline::Settings)) -> DnsService {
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
    routes(&mut settings);
    service.reload(tadoru_core::Revision::new(1), settings);
    let now = Instant::now();
    for n in 0..NAMES {
        let name = Name::from_text(&format!("host{n}.example.{top}.")).expect("a name");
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
    QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 168, high, low], 53535))).expect("not mapped"),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    )
}

/// The routes of a home server: the zones of this build, two forwards and one stub.
fn home_routes(settings: &mut pipeline::Settings) {
    let zones =
        zone::Zones::new(Vec::new(), zone::Served::Locally).expect("the zones of this build");
    let apex = Name::from_text("ad.corp").expect("a name");
    let servers = zone::StubServers::read(
        &apex,
        "ad.corp. 300 IN NS dc1.ad.corp.\ndc1.ad.corp. 300 IN A 192.168.1.5\n",
    )
    .expect("a stub");
    let stub = zone::StubZone::new(
        zone::ZoneId::new("ad-corp").expect("an id"),
        apex,
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    settings.stubs = Arc::new(zone::Stubs::new(vec![stub], &zones).expect("a set of stubs"));
    settings.zones = Arc::new(zones);
    let router = SocketAddr::from(([192, 168, 1, 1], 53));
    settings.forwards = tadoru_core::Forwards::of(
        ["home.lan", "168.192.in-addr.arpa"]
            .into_iter()
            .map(|suffix| {
                tadoru_core::Forward::new(
                    Name::from_text(suffix).expect("a suffix"),
                    tadoru_core::Forwarder::Plain(router),
                    Vec::new(),
                    tadoru_core::Dnssec::Insecure { note: None },
                    false,
                )
            })
            .collect(),
    );
}

/// The text of the zone `example.test` with an A record at each of the `NAMES` hosts.
fn text_of_hosts() -> String {
    let mut text = String::from("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\n");
    text.push_str("ns IN A 192.0.2.1\n");
    for n in 0..NAMES {
        text.push_str(&format!("host{n}.example.test. IN A 192.0.2.1\n"));
    }
    text
}

/// The zone of [`text_of_hosts`], signed.
fn signed_zone_of_hosts(settings: &mut pipeline::Settings, denial: zone::signed_file::Denial) {
    let keys = [signed_zone::TestKey::ed25519(1)];
    let zone = signed_zone::signed("example.test", &text_of_hosts(), denial, &keys);
    let zones = vec![zone.expect("a signed zone")];
    settings.zones = Arc::new(zone::Zones::new(zones, zone::Served::Locally).expect("zones"));
}

/// The copy of the zone of [`text_of_hosts`] that another server signs by NSEC3 with `salt`.
fn copy_of_hosts(settings: &mut pipeline::Settings, salt: usize) {
    let (id, apex) = (zone::ZoneId::new("copy"), Name::from_text("example.test"));
    let (id, apex) = (id.expect("an id"), apex.expect("a name"));
    let source = zone::Zone::read(id.clone(), apex.clone(), &text_of_hosts()).expect("a zone");
    let chain = zone::fixtures::CopyChain::Nsec3 {
        salt: vec![7; salt],
        iterations: zone::copy::Copy::MAX_NSEC3_ITERATIONS,
        named: true,
    };
    let records = zone::fixtures::signed_copy(&source, &[chain], 1);
    let copy = zone::copy::Copy::whole_signed(id, apex, records).expect("a copy");
    let zones = vec![copy.into_zone()];
    settings.zones = Arc::new(zone::Zones::new(zones, zone::Served::Locally).expect("zones"));
}

/// The zone `example.test` with an A record at each of the `NAMES` hosts.
fn zone_of_hosts(settings: &mut pipeline::Settings) {
    let text = text_of_hosts();
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
        &text,
    )
    .expect("a zone");
    let zones = zone::Zones::new(vec![zone], zone::Served::Locally).expect("zones");
    settings.zones = Arc::new(zones);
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
    let service = warm("test", |_| {});
    let queries: Vec<Vec<u8>> = (0..NAMES).map(|n| query_of(n, "test")).collect();
    let routed = warm("com", home_routes);
    let routed_queries: Vec<Vec<u8>> = (0..NAMES).map(|n| query_of(n, "com")).collect();
    let zoned = warm("com", zone_of_hosts);
    let mut out = Vec::with_capacity(1232);

    // Every name is checked once before the timing, so a fixture that went wrong stops the run.
    for (service, queries) in [
        (&service, &queries),
        (&routed, &routed_queries),
        (&zoned, &queries),
    ] {
        for query in queries {
            out.clear();
            let response = runtime.block_on(service.handle(query, context(0), &mut out));
            assert!(matches!(response, Response::Answered));
            check_answer(query, &out);
        }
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

    c.bench_function("handle/cached-a-udp-routes", |b| {
        b.iter(|| {
            next = next.wrapping_add(1);
            out.clear();
            let query = &routed_queries[(next % NAMES) as usize];
            let future = Box::pin(routed.handle(query, context(next % CLIENTS), &mut out));
            let response = runtime.block_on(future);
            assert!(matches!(response, Response::Answered));
            check_answer(query, &out);
            black_box(out.len())
        })
    });

    c.bench_function("handle/zone-a-udp", |b| {
        b.iter(|| {
            next = next.wrapping_add(1);
            out.clear();
            let query = &queries[(next % NAMES) as usize];
            let future = Box::pin(zoned.handle(query, context(next % CLIENTS), &mut out));
            let response = runtime.block_on(future);
            assert!(matches!(response, Response::Answered));
            check_answer(query, &out);
            black_box(out.len())
        })
    });

    c.bench_function("handle/cached-a-udp-clone", |b| {
        b.iter(|| {
            next = next.wrapping_add(1);
            out.clear();
            let query = &queries[(next % NAMES) as usize];
            let future = Box::pin(async {
                let service = service.clone();
                service
                    .handle(query, context(next % CLIENTS), &mut out)
                    .await
            });
            let response = runtime.block_on(future);
            assert!(matches!(response, Response::Answered));
            check_answer(query, &out);
            black_box(out.len())
        })
    });

    let [nsec, nsec3] = [
        zone::signed_file::Denial::Nsec,
        zone::signed_file::Denial::Nsec3,
    ]
    .map(|denial| warm("com", |settings| signed_zone_of_hosts(settings, denial)));
    let [bare, salted] = [0, 255].map(|salt| warm("com", |settings| copy_of_hosts(settings, salt)));
    for (case, signed, label, answers, authorities) in [
        ("handle/zone-signed-a-udp-do", &nsec, "host", 2, &[0][..]),
        ("handle/zone-signed-missing-udp-do", &nsec, "none", 0, &[6]),
        (
            "handle/zone-signed-missing-nsec3-udp-do",
            &nsec3,
            "none",
            0,
            &[4, 6, 8],
        ),
        (
            "handle/zone-copied-missing-nsec3-150-udp-do",
            &bare,
            "none",
            0,
            &[4, 6, 8],
        ),
        (
            "handle/zone-copied-missing-nsec3-150-salted-udp-do",
            &salted,
            "none",
            0,
            &[4, 6, 8],
        ),
    ] {
        let queries: Vec<Vec<u8>> = (0..NAMES)
            .map(|n| {
                let name = format!("{label}{n}.example.test");
                let bits = signed_zone::Bits {
                    size: Some(1_232),
                    ..signed_zone::DO
                };
                signed_zone::query(&name, dns_proto::RecordType::A, bits)
            })
            .collect();
        c.bench_function(case, |b| {
            b.iter(|| {
                next = next.wrapping_add(1);
                out.clear();
                let query = &queries[(next % NAMES) as usize];
                let future = Box::pin(signed.handle(query, context(next % CLIENTS), &mut out));
                let response = runtime.block_on(future);
                assert!(matches!(response, Response::Answered));
                assert_eq!(out[6..8], [0, answers]);
                assert!(out[8] == 0 && authorities.contains(&out[9]));
                black_box(out.len())
            })
        });
    }

    let queries = Arc::new(queries);
    c.bench_function("handle/cached-a-udp-4-threads", |b| {
        b.iter_custom(|iters| on_threads(&service, &queries, iters));
    });
}

/// The time that `WORKERS` threads take to answer `iters` queries together, each query through a
/// clone of `service` of its own, from the moment before the gate that starts them to the end of
/// the last one.
fn on_threads(service: &DnsService, queries: &Arc<Vec<Vec<u8>>>, iters: u64) -> Duration {
    // Two gates: every worker is ready before the clock starts, and none runs a query before it.
    let ready = Arc::new(Barrier::new(WORKERS as usize + 1));
    let start = Arc::new(Barrier::new(WORKERS as usize + 1));
    let workers: Vec<_> = (0..WORKERS)
        .map(|worker| {
            // The rest of the division goes to the first workers, so the shares add up to `iters`.
            let share = iters / u64::from(WORKERS)
                + u64::from(u64::from(worker) < iters % u64::from(WORKERS));
            let service = service.clone();
            let queries = Arc::clone(queries);
            let ready = Arc::clone(&ready);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .expect("a runtime");
                let mut out = Vec::with_capacity(1232);
                let clients = CLIENTS / WORKERS;
                ready.wait();
                start.wait();
                for n in 0..share {
                    let n = (n % u64::from(NAMES * clients)) as u32;
                    out.clear();
                    let query = &queries[(n % NAMES) as usize];
                    let client = worker * clients + n % clients;
                    let future = Box::pin(async {
                        let service = service.clone();
                        service.handle(query, context(client), &mut out).await
                    });
                    let response = runtime.block_on(future);
                    assert!(matches!(response, Response::Answered));
                    check_answer(query, &out);
                    black_box(out.len());
                }
                Instant::now()
            })
        })
        .collect();
    ready.wait();
    let began = Instant::now();
    start.wait();
    let ended = workers
        .into_iter()
        .map(|worker| worker.join().expect("a worker ends"))
        .max()
        .unwrap_or(began);
    ended.saturating_duration_since(began)
}

criterion_group!(benches, handle);
criterion_main!(benches);
