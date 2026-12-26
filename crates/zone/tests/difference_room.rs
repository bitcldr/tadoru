//! The memory of the comparison of two versions, against the room that a run asks for, by the heap
//! profiler of `dhat`, which replaces the global allocator of this test binary. One test alone, so no
//! other test of this binary allocates while it counts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use dns_proto::{Name, Record};
use zone::sign::SignedSize;
use zone::{Compared, Zone, ZoneId};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// What an allocator puts beside each block, at most: its head, and the octets that round it.
const BLOCK: usize = 32;

/// The zone file of a version.
fn file(serial: u32, records: impl IntoIterator<Item = String>) -> String {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    text.extend(records);
    text
}

fn zone(text: &str) -> Arc<Zone> {
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), text).unwrap())
}

/// A TXT record of `strings` strings of 250 octets, of which each number has its own.
fn text(number: usize, strings: usize) -> String {
    let string = format!(" \"{number:0>250}\"");
    format!("t{number} IN TXT{}\n", string.repeat(strings))
}

/// A delegation at an owner of about 240 octets.
fn delegation(number: usize) -> String {
    let labels = ["a", "b", "c"].map(|one| one.repeat(63)).join(".");
    format!("d{number:0>35}.{labels} IN NS ns\n")
}

/// An APL record of 520 prefixes of one address each, of 8 octets on the wire. A list that grows by
/// doubling has much spare room at this count.
fn prefixes(number: usize) -> String {
    let items = (0..520).map(|item| format!(" 1:10.{number}.{}.{}/32", item / 256, item % 256));
    format!("p{number} IN APL{}\n", items.collect::<String>())
}

/// An SVCB record of 1,000 protocols of one octet, each of 2 octets on the wire.
fn protocols(number: usize) -> String {
    format!("s{number} IN SVCB 1 . alpn={}\n", ["a"; 1_000].join(","))
}

/// An HTTPS record of 1,000 keys with no value, each of 4 octets on the wire.
fn keys(number: usize) -> String {
    let keys = (0..1_000).map(|key| format!(" key{}", 1_000 + key));
    format!("k{number} IN HTTPS 1 .{}\n", keys.collect::<String>())
}

/// A NAPTR record. Its three strings and one name, the root here, are the most blocks of a record with
/// no list.
fn rule(number: usize) -> String {
    format!("n{number} IN NAPTR 1 1 \"u\" \"x\" \"!^.*$!a!\" .\n")
}

/// The comparison of two versions, with its difference, holds no more than `works` of the version
/// that it is for: a few long records that are gone beside as many octets that stay, small records of
/// which each one is another, long records that came, delegations at long names that are gone, and
/// for each type with a list of parts, records whose parts take far more memory than octets, gone and
/// new. The version itself with its spare room is within `keeps`.
/// Each difference is kept, so its records and the octets that find a record twice were there at
/// once. Breaks: count the octets once; count the records of one version; leave out
/// the parts of either version, or of the one that stays.
#[test]
fn a_comparison_holds_no_more_than_the_room_of_its_run() {
    let long = |range: std::ops::Range<usize>| range.map(|number| text(number, 80));
    let small =
        |range: std::ops::Range<usize>| range.map(|number| format!("h{number} IN A 192.0.2.1\n"));
    let cases = [
        (
            "long and gone",
            file(1, long(0..390)),
            file(2, long(190..390)),
        ),
        ("long and new", file(1, long(0..10)), file(2, long(0..200))),
        (
            "small",
            file(1, small(0..9_000).chain(long(0..20))),
            file(2, small(9_000..18_100).chain(long(0..20))),
        ),
        (
            "delegations",
            file(1, (0..4_000).map(delegation).chain(long(0..60))),
            file(2, long(0..60)),
        ),
        (
            "prefixes that are gone",
            file(1, (0..128).map(prefixes).chain(long(0..30))),
            file(2, long(0..30)),
        ),
        (
            "prefixes that came",
            file(1, long(0..5)),
            file(2, (0..128).map(prefixes).chain(long(0..5))),
        ),
        (
            "protocols that are gone",
            file(1, (0..200).map(protocols).chain(long(0..30))),
            file(2, long(0..30)),
        ),
        (
            "keys that are gone",
            file(1, (0..120).map(keys).chain(long(0..30))),
            file(2, long(0..30)),
        ),
        (
            "keys that came",
            file(1, long(0..5)),
            file(2, (0..120).map(keys).chain(long(0..5))),
        ),
        (
            "rules that are gone",
            file(1, (0..9_000).map(rule).chain(long(0..25))),
            file(2, long(0..25)),
        ),
    ];
    for (name, before, after) in cases {
        let before = zone(&before);
        let profiler = dhat::Profiler::builder().testing().build();
        let after = zone(&after);
        let stats = dhat::HeapStats::get();
        drop(profiler);
        let kept = stats.curr_bytes + stats.curr_blocks * BLOCK;
        let size = SignedSize {
            signatures: 0,
            records: after.holds().count(),
            octets: after.holds().map(Record::wire_len).sum(),
            parts: after.holding().parts,
        };
        assert_eq!(size.records, after.holding().records);
        let room = size.room(before.holding());
        println!("{name}: kept {kept} of {}", room.keeps);
        assert!(kept <= room.keeps, "{name}: {kept} of {}", room.keeps);
        let works = room.works;
        let profiler = dhat::Profiler::builder().testing().build();
        let compared = Compared::of(before, after);
        let stats = dhat::HeapStats::get();
        drop(profiler);
        let held = stats.max_bytes + stats.max_blocks * BLOCK;
        println!("{name}: held {held} of {works}, {size:?}");
        assert!(held <= works, "{name}: {held} of {works}");
        // The difference is there, so its records and their identities were too.
        assert_eq!(compared.empties(), None, "{name}");
    }
}
