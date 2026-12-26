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

fn zone(serial: u32, records: impl IntoIterator<Item = String>) -> Arc<Zone> {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n"
    );
    text.extend(records);
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), &text).unwrap())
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

/// The comparison of two versions, with its difference, holds no more than `works` of the version
/// that it is for: a few long records that are gone beside as many octets that stay, small records of
/// which each one is another, long records that came, and delegations at long names that are gone.
/// Each difference is kept, so its records and the octets that find a record twice were there at
/// once. Breaks: count the octets once; count the records of one version.
#[test]
fn a_comparison_holds_no_more_than_the_room_of_its_run() {
    let long = |range: std::ops::Range<usize>| range.map(|number| text(number, 80));
    let small =
        |range: std::ops::Range<usize>| range.map(|number| format!("h{number} IN A 192.0.2.1\n"));
    let cases = [
        (
            "long and gone",
            zone(1, long(0..390)),
            zone(2, long(190..390)),
        ),
        ("long and new", zone(1, long(0..10)), zone(2, long(0..200))),
        (
            "small",
            zone(1, small(0..9_000).chain(long(0..20))),
            zone(2, small(9_000..18_100).chain(long(0..20))),
        ),
        (
            "delegations",
            zone(1, (0..4_000).map(delegation).chain(long(0..60))),
            zone(2, long(0..60)),
        ),
    ];
    for (name, before, after) in cases {
        let size = SignedSize {
            signatures: 0,
            records: after.holds().count(),
            octets: after.holds().map(Record::wire_len).sum(),
        };
        let works = size.room(before.holds().count()).works;
        let profiler = dhat::Profiler::builder().testing().build();
        let compared = Compared::of(before, after);
        let stats = dhat::HeapStats::get();
        drop(profiler);
        let held = stats.max_bytes + stats.max_blocks * BLOCK;
        println!("{name}: held {held} of {works}, {size:?}");
        assert!(held <= works, "{name}: {held} of {works}");
        // Without a difference, it holds no list.
        assert!(held > size.octets, "{name}: {held} of {size:?}");
        drop(compared);
    }
}
