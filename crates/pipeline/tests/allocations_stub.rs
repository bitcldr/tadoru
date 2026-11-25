//! The allocations of a cached A answer over UDP under a `[[stub]]`.
//!
//! A query on a stub goes through the walk of the stub, and the chain that follows an alias out of
//! the stub is boxed. The box is for a chain that goes on. An answer with no alias leaves with no
//! box, and with none of the work of the chain either: no copy of the name and no state of a
//! chase. So a cached answer of a stub costs 12 blocks, where it cost 16 with the chain run
//! unboxed, and would cost 17 with it boxed for every answer. This test holds the count to
//! `BUDGET`, so a box that every answer pays shows as five blocks more.
//!
//! The first query walks to a server on loopback, which fills the cache. The second is the one
//! that is counted. `dhat` replaces the global allocator of this test binary, so the binary holds
//! this one test, for the reason `tests/allocations.rs` gives. The count is of the second query, on
//! the thread of the test, in a runtime of one thread. The loopback server runs on a thread of its
//! own and answers once, before the count starts.

// The route of a walk to a server on loopback exists in a build with debug assertions only, so a
// release build has no test here.
#![cfg(debug_assertions)]
// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, Name, RData, Record, Ttl};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Response, Transport, WalkBase};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The allocations that one cached A answer under a stub makes today. A task that lowers the count
/// lowers this number, and no commit raises it without saying why. A stub costs more than a
/// forward, because its walk names the route and the part of the cache.
const BUDGET: u64 = 12;

/// The one server that the stub names.
const DC1: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

/// `host.corp.test.` type A, class IN, with the RD bit and no EDNS.
fn query() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["host", "corp", "test"] {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

fn context() -> QueryContext {
    QueryContext {
        client: PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).expect("not mapped"),
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport: Transport::Udp,
        max_udp_payload: 1232,
        received_at: Instant::now(),
        client_address: None,
        relays: Relays::PLAIN,
        gate: None,
    }
}

/// A server on loopback that answers each A question with `192.0.2.7`, until `stop` is set.
fn loopback(stop: Arc<AtomicBool>) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).expect("a socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("a timeout");
    let local = socket.local_addr().expect("an address");
    let thread = std::thread::spawn(move || {
        let mut buffer = vec![0u8; 4096];
        while !stop.load(Ordering::SeqCst) {
            let Ok((len, from)) = socket.recv_from(&mut buffer) else {
                continue;
            };
            let Ok(request) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = request.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&request, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                question.name.clone(),
                Class::IN,
                Ttl::new(3_600).expect("a ttl"),
                RData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).expect("a reply");
            let _ = socket.send_to(&out, from);
        }
    });
    (local, thread)
}

/// A service whose stub `corp.test` walks to `server` for its one name server.
fn serving(server: SocketAddr) -> DnsService {
    let name = |text: &str| Name::from_text(text).expect("a name");
    let text = format!("corp.test. 300 IN NS dc1.corp.test.\ndc1.corp.test. 300 IN A {DC1}\n");
    let servers = zone::StubServers::read(&name("corp.test."), &text).expect("a stub");
    let stub = zone::StubZone::new(
        zone::ZoneId::new("corp-test").expect("an id"),
        name("corp.test."),
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    let base = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(2)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(Vec::new())
    .with_route(IpAddr::V4(DC1), server);
    let zones = Arc::<zone::Zones>::default();
    let service = DnsService::new().with_cache(Arc::new(cache::Cache::new(
        cache::TtlLimits::default(),
        cache::StaleLimits::OFF,
        cache::Cache::DEFAULT_BYTES,
    )));
    let mut settings = service.settings();
    settings.walk = Some(WalkBase::Stubs(base));
    settings.stubs = Arc::new(zone::Stubs::new(vec![stub], &zones).expect("stubs"));
    settings.zones = zones;
    service.reload(tadoru_core::Revision::new(1), settings);
    service
}

#[test]
fn a_cached_a_answer_under_a_stub_stays_within_its_budget() {
    let stop = Arc::new(AtomicBool::new(false));
    let (server, thread) = loopback(Arc::clone(&stop));
    let service = serving(server);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()
        .expect("a runtime");
    let query = query();
    let mut out = Vec::with_capacity(1232);

    // The first query walks to the server and fills the cache.
    let response = runtime.block_on(service.handle(&query, context(), &mut out));
    assert!(matches!(response, Response::Answered));
    out.clear();
    // The count is of the second, with the loopback server idle.
    let _profiler = dhat::Profiler::builder().testing().build();
    let future = Box::pin(service.handle(&query, context(), &mut out));
    let before = dhat::HeapStats::get();
    let response = runtime.block_on(future);
    let after = dhat::HeapStats::get();
    stop.store(true, Ordering::SeqCst);
    thread.join().expect("the server thread ends");
    assert!(matches!(response, Response::Answered));
    let message = Message::parse(&out).expect("the answer parses");
    assert_eq!(message.rcode(), dns_proto::Rcode::NOERROR);
    assert_eq!(
        message.answers.first().map(|answer| answer.rdata.clone()),
        Some(RData::A(Ipv4Addr::new(192, 0, 2, 7))),
        "the cached answer of the stub"
    );

    let blocks = after.total_blocks - before.total_blocks;
    println!("allocations of one cached A answer under a stub: {blocks} blocks");
    assert_eq!(
        blocks, BUDGET,
        "the count moved: a rise is a regression, and a fall is a gain that lowers BUDGET"
    );
}
