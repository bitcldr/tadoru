//! The allocation budgets of the answers of a signed zone to a query with DO set, over UDP, one for
//! each kind of answer that carries a signature or a proof. `tests/allocations_zone.rs` holds those
//! of a zone that is not signed.
//!
//! The count comes from the heap profiler of `dhat` in its testing mode, and fails above and below
//! `BUDGETS` and `HASHED_BUDGETS`. The binary holds this one test, and each query runs after a warm-up of the same query.
//!
//! To read the counts, run `cargo test -p pipeline --test allocations_zone_signed -- --nocapture`.

#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

#[path = "support/signed_zone.rs"]
mod signed_zone;

use dns_proto::{Message, RecordType};
use least::least;
use pipeline::Transport;
use signed_zone::{DO, EXAMPLE, Server, TestKey, query, signed};
use zone::signed_file::Denial;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// A question, the records of the answer and authority sections, and the allocations of the answer.
/// They count the buffer of the reply too, which starts empty here.
type Case = (&'static str, RecordType, [usize; 2], u64);

/// The answers of the zone with NSEC.
#[rustfmt::skip]
const BUDGETS: [Case; 8] = [
    ("ns1.example", RecordType::A, [2, 0], 20),
    ("a.example", RecordType::DS, [2, 0], 21),
    ("ns1.example", RecordType::MX, [0, 4], 30),
    ("a.z.w.example", RecordType::AAAA, [0, 6], 44),
    ("ml.example", RecordType::A, [0, 6], 43),
    ("q.w.example", RecordType::MX, [2, 2], 55),
    ("mc.a.example", RecordType::MX, [0, 4], 31),
    ("mc.b.example", RecordType::MX, [0, 4], 32),
];

/// The answers of the same zone with NSEC3 that carry a proof. Each hashes four names at most.
#[rustfmt::skip]
const HASHED_BUDGETS: [Case; 5] = [
    ("ns1.example", RecordType::MX, [0, 4], 35),
    ("a.z.w.example", RecordType::AAAA, [0, 6], 63),
    ("ml.example", RecordType::A, [0, 8], 68),
    ("q.w.example", RecordType::MX, [2, 2], 64),
    ("mc.b.example", RecordType::MX, [0, 4], 37),
];

#[test]
fn each_signed_answer_stays_within_its_budget() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    metrics::set_global_recorder(recorder).expect("no recorder is installed yet");
    let _profiler = dhat::Profiler::builder().testing().build();
    let moved =
        "a count moved: a rise is a regression, and a fall is a gain that lowers its budget";
    let hashed = counted(Denial::Nsec3, HASHED_BUDGETS);
    assert_eq!(counted(Denial::Nsec, BUDGETS), BUDGETS, "{moved}");
    assert_eq!(hashed, HASHED_BUDGETS, "{moved}");
}

/// `cases` with the count of each answer, from the zone with `denial`.
fn counted<const N: usize>(denial: Denial, mut cases: [Case; N]) -> [Case; N] {
    let zone = signed("example", EXAMPLE, denial, &[TestKey::ed25519(1)]).expect("a zone");
    let server = Server::serving(vec![zone]);
    for (asked, qtype, held, count) in &mut cases {
        let query = query(asked, *qtype, DO);
        server.ask(&query, Transport::Udp);
        let mut reply = Vec::new();
        let (blocks, bytes) = least(|| {
            let before = dhat::HeapStats::get();
            reply = server.ask(&query, Transport::Udp);
            let after = dhat::HeapStats::get();
            (
                after.total_blocks - before.total_blocks,
                after.total_bytes - before.total_bytes,
            )
        });
        let message = Message::parse(&reply).expect("the answer parses");
        let sections = [message.answers.len(), message.authorities.len()];
        assert_eq!(sections, *held, "{asked} {qtype}");
        *count = blocks;
        println!("{asked} {qtype}: {count} blocks, {bytes} bytes");
    }
    cases
}
