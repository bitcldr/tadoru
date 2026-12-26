//! A lookup at the apex of a signed zone allocates nothing, also for a name in mixed case, as a
//! query sends it.
//!
//! dhat counts the allocations of the whole process, so this file holds one test.
#![allow(clippy::expect_used)]

#[path = "support/least.rs"]
mod least;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Serial, Ttl,
};
use least::least;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

#[test]
fn a_lookup_at_the_apex_of_a_signed_zone_allocates_nothing() {
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .expect("a zone");
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(9);
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let key = Record::new(
        zone.apex().clone(),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::Dnskey(key),
    );
    let mut overlay = vec![key];
    overlay.extend(zone::fixtures::signed_chain(&zone, 1, 2));
    let zone = zone.with_signed(soa, overlay).expect("a signed zone");
    let name = Name::from_text("ExAmPlE.TeSt").expect("a name");

    let _profiler = dhat::Profiler::builder().testing().build();
    for rtype in [RecordType::DNSKEY, RecordType::SOA, RecordType::ANY] {
        let blocks = least(|| {
            let before = dhat::HeapStats::get().total_blocks;
            let found = zone.look_up(&name, rtype);
            let after = dhat::HeapStats::get().total_blocks;
            assert!(matches!(found, zone::Found::Data(_)), "{rtype}: {found:?}");
            after - before
        });
        assert_eq!(blocks, 0, "{rtype}");
    }
}
