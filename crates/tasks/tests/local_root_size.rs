//! The root of the bench `local_root`: it has the size and the shape of the real root, and each
//! step of a try passes on it, so the bench times copies that load. A second try at the next serial
//! loads over the first, as each later try of the bench does.

// A test panics where a program would answer, and that is the point of `expect` here.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::time::SystemTime;

use dns_proto::RecordType;

#[path = "../benches/common/root.rs"]
mod root;
// The times of the steps are the bench's to print, and this test reads none.
#[allow(dead_code)]
#[path = "../benches/common/tried.rs"]
mod tried;

const SERIAL: u32 = 2_026_121_900;

/// The counts of the generated root by type. The real root of 2026-12-09 holds 24,904 records:
/// NS 7,565, A 5,918, AAAA 5,634, RRSIG 2,791, DS 1,555, NSEC 1,436, DNSKEY 3, ZONEMD 1 and SOA 1.
const COUNTS: [(RecordType, usize); 9] = [
    (RecordType::NS, 7_551),
    (RecordType::A, 5_813),
    (RecordType::AAAA, 5_668),
    (RecordType::RRSIG, 2_820),
    (RecordType::DS, 1_561),
    (RecordType::NSEC, 1_451),
    (RecordType::DNSKEY, 3),
    (RecordType::ZONEMD, 1),
    (RecordType::SOA, 1),
];

/// The root holds 1,450 TLDs, one NSEC at each with the apex, and the counts of [`COUNTS`], 24,869
/// records. Then two tries load it, each through every step. Break: the ZONEMD digest taken over
/// the records without the SOA, which the step `zonemd` refuses.
#[test]
fn the_root_of_the_bench_has_the_real_size_and_each_step_of_a_try_takes_it() {
    let generator = root::Generator::new(SystemTime::now());
    let records = generator.root(SERIAL);
    let mut counts: BTreeMap<RecordType, usize> = BTreeMap::new();
    for record in &records {
        *counts.entry(record.record_type()).or_default() += 1;
    }
    assert_eq!(counts, BTreeMap::from(COUNTS));
    let cuts = records
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC && !record.name.is_root())
        .count();
    assert_eq!(cuts, root::TLDS);
    assert_eq!(
        records.len(),
        COUNTS.iter().map(|(_, count)| count).sum::<usize>()
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the runtime");
    let source = runtime.block_on(tried::Source::start());
    let client = resolver::UpstreamClient::new();
    let mut server =
        runtime.block_on(async { tried::Server::new(source.address, generator.anchors()) });
    for serial in [SERIAL, SERIAL + 1] {
        let wire = source.serve(&generator.root(serial));
        assert!(wire.messages > 1, "the answer takes many messages");
        let mut probed = Vec::new();
        server.try_once(&runtime, &client, source.address, &mut |step| {
            probed.push(step);
        });
        assert_eq!(probed, (0..tried::STEPS.len()).collect::<Vec<_>>());
        let report = server.slot.report(SystemTime::now(), None);
        assert_eq!(report.serial.map(dns_proto::Serial::value), Some(serial));
        let book = server.live.local_root();
        let held = book.copy().expect("the book holds the copy");
        assert_eq!(held.serial().value(), serial);
        assert_eq!(held.records().received_len(), records.len());
    }
}
