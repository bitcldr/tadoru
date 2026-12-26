//! The allocation budgets of the answers from a zone that is not signed, over UDP.
//!
//! Six questions, each with DO clear and with DO set: data, no data, no such name, a referral, and
//! an alias in one zone and through two. A change that puts a signed form beside a zone shows here
//! that a zone with none costs what it did. Each query has RD clear and an OPT record, so the two
//! of a pair differ in the DO bit alone.
//!
//! The count comes from the heap profiler of `dhat` in its testing mode. It fails above and below
//! `BUDGETS`, as `tests/allocations.rs` does, for the same reasons: the equal numbers are the
//! point. The binary holds this one test, and each query runs on the thread of the test, after a
//! warm-up of the same query.
//!
//! To read the counts, run `cargo test -p pipeline --test allocations_zone -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

use least::least;
use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::{Name, Rcode, RecordType};
use pipeline::{DnsService, PeerAddress, QueryContext, Relays, Response, Transport};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// A question, what its answer holds (the code, the AA bit, the records of the answer and
/// authority sections), and the allocations that it makes today with DO clear and with DO set. A
/// task that lowers a count lowers it here, and no commit raises one without saying why.
type Case = (
    &'static str,
    RecordType,
    Rcode,
    bool,
    usize,
    usize,
    [u64; 2],
);

#[rustfmt::skip]
const BUDGETS: [Case; 7] = [
    ("host.example.test", RecordType::A, Rcode::NOERROR, true, 1, 0, [11, 11]),
    ("host.example.test", RecordType::AAAA, Rcode::NOERROR, true, 0, 1, [13, 13]),
    ("none.example.test", RecordType::A, Rcode::NXDOMAIN, true, 0, 1, [14, 14]),
    ("www.sub.example.test", RecordType::A, Rcode::NOERROR, false, 0, 1, [14, 14]),
    ("alias.example.test", RecordType::A, Rcode::NOERROR, true, 2, 0, [17, 17]),
    ("far.example.test", RecordType::A, Rcode::NOERROR, true, 2, 0, [18, 18]),
    ("host.example.test", RecordType::ANY, Rcode::NOERROR, true, 1, 0, [13, 13]),
];

fn zone(id: &str, apex: &str, records: &str) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\n\
         ns IN A 192.0.2.1\nhost IN A 192.0.2.10\n{records}"
    );
    zone::Zone::read(
        zone::ZoneId::new(id).expect("an id"),
        Name::from_text(apex).expect("a name"),
        &text,
    )
    .expect("a zone")
}

/// `name` with `qtype`, class IN, with RD clear and an OPT record.
fn query(name: &str, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') {
        bytes.push(u8::try_from(label.len()).expect("a short label"));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    // The OPT record: the root, type 41, a payload of 1232, version 0 and the flags.
    let flags = if dnssec_ok { 0x80 } else { 0 };
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, flags, 0, 0, 0]);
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

#[test]
fn each_answer_from_an_unsigned_zone_stays_within_its_budget() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let zones = vec![
        zone(
            "example-test",
            "example.test",
            "alias IN CNAME host\nfar IN CNAME host.other.test.\n\
             sub IN NS ns.sub\nns.sub IN A 192.0.2.2\n",
        ),
        zone("other-test", "other.test", ""),
    ];
    let zones = zone::Zones::new(zones, zone::Served::Upstream).expect("zones");
    let service = DnsService::new().with_zones(Arc::new(zones));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let mut out = Vec::with_capacity(1232);
    let _profiler = dhat::Profiler::builder().testing().build();

    let mut counted = BUDGETS;
    for (name, qtype, rcode, authoritative, answers, authorities, counts) in &mut counted {
        for (dnssec_ok, count) in [false, true].into_iter().zip(counts) {
            let query = query(name, *qtype, dnssec_ok);
            // The warm-up: the first query grows what every later one finds ready.
            out.clear();
            let response = runtime.block_on(service.handle(&query, context(), &mut out));
            assert!(matches!(response, Response::Answered));

            let (blocks, bytes) = least(|| {
                out.clear();
                let ctx = context();
                let future = Box::pin(service.handle(&query, ctx, &mut out));
                let before = dhat::HeapStats::get();
                let response = runtime.block_on(future);
                let after = dhat::HeapStats::get();
                assert!(matches!(response, Response::Answered));
                (
                    after.total_blocks - before.total_blocks,
                    after.total_bytes - before.total_bytes,
                )
            });
            // The answer is read after the count, so the parse is not in it.
            let message = dns_proto::Message::parse(&out).expect("the answer parses");
            let held = (
                message.rcode(),
                message.flags.authoritative(),
                message.answers.len(),
                message.authorities.len(),
            );
            let wanted = (*rcode, *authoritative, *answers, *authorities);
            assert_eq!(held, wanted, "{name} {qtype:?}, DO {dnssec_ok}");

            *count = blocks;
            println!("{name} {qtype:?}, DO {dnssec_ok}: {count} blocks, {bytes} bytes");
        }
    }
    assert_eq!(
        counted, BUDGETS,
        "a count moved: a rise is a regression, and a fall is a gain that lowers BUDGETS"
    );
}
