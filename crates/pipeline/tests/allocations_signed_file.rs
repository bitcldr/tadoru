//! The file of a signed version takes no room for what it only claims: a reader of a header that
//! names the largest body over a short file, and a writer of a zone above the limit.
//!
//! dhat counts the allocations of the whole process, so this file holds one test.
#![allow(clippy::expect_used)]

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Ttl,
};
use zone::signed_file::{
    Base, Change, Denial, Encoded, Made, NotWritten, Policy, SignedFile, SignedFileError,
};
use zone::{Zone, ZoneId};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The room that a refusal can take: the buffer of the body and a few names.
const ROOM: u64 = 256 * 1024;

fn apex() -> Name<'static> {
    Name::from_text("example.test").expect("a name")
}

/// The zone with `hosts` names, signed with a signature of `octets` octets at each of them.
fn signed(hosts: u32, octets: usize) -> Zone {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns.example.net.\n",
    );
    for host in 0..hosts {
        text.push_str(&format!("h{host} IN A 192.0.2.1\n"));
    }
    let id = ZoneId::new("example-test").expect("an id");
    let zone = Zone::read(id, apex(), &text).expect("a zone");
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let ttl = |seconds| Ttl::new(seconds).expect("a ttl");
    let mut overlay = vec![Record::new(
        apex(),
        Class::IN,
        ttl(3_600),
        RData::Dnskey(key.clone()),
    )];
    for host in 0..hosts {
        let owner = Name::from_text(&format!("h{host}.example.test")).expect("a name");
        let signature = Rrsig::new(
            RecordType::A,
            Algorithm::ECDSAP256SHA256,
            3,
            300,
            2_000_000_000,
            1_900_000_000,
            key.key_tag(),
            apex(),
            vec![2; octets],
        );
        overlay.push(Record::new(
            owner,
            Class::IN,
            ttl(300),
            RData::Rrsig(signature),
        ));
    }
    overlay.extend(zone::fixtures::signed_chain(&zone, key.key_tag(), 2));
    zone.with_signed(soa, overlay).expect("a signed zone")
}

/// A header of a small version, then changed to name 1,000,000 records and 256 MiB of body.
fn claiming_the_largest_body() -> Vec<u8> {
    let made = Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Renewal,
    };
    let mut file = Vec::new();
    let encoded = Encoded::of(&signed(1, 64)).expect("a version");
    encoded.write_to(&made, &mut file).expect("a write");
    let length = usize::from(u16::from_be_bytes([file[10], file[11]]));
    let end = length - 32;
    file[end - 12..end - 8].copy_from_slice(&1_000_000_u32.to_be_bytes());
    file[end - 8..end].copy_from_slice(&SignedFile::MAX_OCTETS.to_be_bytes());
    let sum = blake3::Hasher::new_derive_key("tadoru 2026-12-24 signed file header")
        .update(&file[..end])
        .finalize();
    file[end..length].copy_from_slice(sum.as_bytes());
    file
}

#[test]
fn a_refusal_takes_no_room_for_what_a_file_or_a_zone_claims() {
    let file = claiming_the_largest_body();
    let header = u64::from(u16::from_be_bytes([file[10], file[11]]));
    // 4,200 signatures of 64,000 octets are past the most octets of one file.
    let above = signed(4_200, 64_000);
    let apex = apex();

    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get().total_bytes;
    let length = header + SignedFile::MAX_OCTETS;
    let read = SignedFile::read_from(&apex, length, &mut &file[..]);
    let taken = dhat::HeapStats::get().total_bytes - before;
    assert!(matches!(read, Err(SignedFileError::Short)), "{read:?}");
    assert!(taken < ROOM, "{taken} octets");

    let before = dhat::HeapStats::get().total_bytes;
    let refused = Encoded::of(&above);
    let taken = dhat::HeapStats::get().total_bytes - before;
    assert!(
        matches!(refused, Err(NotWritten::AboveLimit { .. })),
        "{:?}",
        refused.map(|encoded| encoded.version())
    );
    assert!(taken < ROOM, "{taken} octets");
}
