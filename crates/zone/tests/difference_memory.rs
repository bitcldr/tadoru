//! How much memory the walk of `Zone::difference` holds at once (IX2P-003 of the plan pass of
//! `docs/12-zone-replication/03-ixfr.md`, task 5a, and R-IX5-001 of its review).
//!
//! The walk counts first and keeps no record until it knows that the difference fits its limit,
//! and it charges each index that it builds against the limit. So a walk that stops holds at most
//! one index, and a walk that gives a difference holds the difference, the index of one owner and
//! the check of `Difference::new`: at most twice the memory of the difference and the index. Beside
//! those, every walk holds the two buffers of its comparison, a fixed 128 KiB at most.
//!
//! The cases: one change in a set of 99,000 records; a new lifetime of every record of that set,
//! which the limit refuses before its index is built; an addition of 50,000 records at exactly its
//! limit and one octet below it; and a block of 1,000 records at one owner with a new lifetime, at
//! exactly the difference and its index and one octet below; and thirty records of about 60,000
//! octets of data that do not change, where the walk holds its two buffers alone. The control
//! builds the forms of the
//! whole zone, as a walk that keeps every record would, so a measure that cannot see such a walk
//! fails the case rather than passing it.
//!
//! How each case is measured is in `tests/support/peak.rs`. Linux with glibc only, because
//! `/proc` and the threshold of `malloc` are.
#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The measure of `memory.rs`, whose margin for a control that reads low this file does not use.
#[allow(dead_code)]
#[path = "support/peak.rs"]
mod peak;
use peak::{can_measure, child_step, in_a_child, peak_of, report};

use dns_proto::Name;
use zone::{
    DifferenceError, Fresh, MAX_ZONES, Owners, Publish, Published, Served, Zone, ZoneId, Zones,
};

/// The records of the large set.
const RECORDS: usize = 99_000;

/// The records that the large addition adds, each at an owner of its own.
const ADDED: usize = 50_000;

/// The records of the retimed block, at one owner.
const BLOCK: usize = 1_000;

/// The limit of a walk of the large set: far below its index, and far above one change.
const LIMIT: usize = 64 * 1024;

/// What a walk may hold beside what it is charged for: the two buffers of its comparison and the
/// pages that the measure counts in batches. An index of the large set that the walk did not
/// charge raised the peak by more than 500 KiB, where a walk that charged it raised it by nothing.
const SLACK: u64 = 256 * 1024;

/// The zone at `serial` with the SOA, the NS of the apex, the address of `ns`, and `body`.
fn zone(serial: u32, body: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{body}"
        ),
    )
    .unwrap()
}

/// The large set at `big`, each record at `ttl`, and the record `changed` in another value.
fn big(ttl: u32, changed: Option<usize>) -> String {
    (0..RECORDS)
        .map(|at| match changed == Some(at) {
            true => format!("big {ttl} IN TXT \"changed\"\n"),
            false => format!("big {ttl} IN TXT \"r{at}\"\n"),
        })
        .collect()
}

/// `ADDED` addresses, each at an owner of its own.
fn added() -> String {
    (0..ADDED)
        .map(|at| {
            format!(
                "a{at} IN A 10.{}.{}.{}\n",
                at >> 16,
                (at >> 8) & 255,
                at & 255
            )
        })
        .collect()
}

/// The block at `t`, each record at `ttl`.
fn block(ttl: u32) -> String {
    (0..BLOCK)
        .map(|at| format!("t {ttl} IN TXT \"b{at}\"\n"))
        .collect()
}

/// The two versions of a case.
fn versions(case: &str) -> (Zone, Zone) {
    match case {
        "large set" => (
            zone(1, &big(300, None)),
            zone(2, &big(300, Some(RECORDS / 2))),
        ),
        "every lifetime" => (zone(1, &big(300, None)), zone(2, &big(60, None))),
        "large addition" => (zone(1, ""), zone(2, &added())),
        "retimed block" => (zone(1, &block(300)), zone(2, &block(60))),
        "long data" => (zone(1, &long()), zone(2, &long())),
        _ => panic!("no case {case}"),
    }
}

/// The records of the case of long data, each of about 60,000 octets of data, at one owner.
const LONG: usize = 30;

/// `LONG` text records at `long`, each of 236 strings of 254 octets, which the version after keeps
/// as they are.
fn long() -> String {
    (0..LONG)
        .map(|at| {
            let strings: String = (0..236)
                .map(|string| format!(" \"{at:03}{string:03}{}\"", "x".repeat(248)))
                .collect();
            format!("long IN TXT{strings}\n")
        })
        .collect()
}

/// What the walk holds beside what it charges: the two buffers that a comparison writes the data
/// of two records into, each at most the 65,535 octets of the data of one record, which the
/// allocator rounds to 64 KiB.
const BUFFERS: u64 = 2 * 64 * 1024;

/// The slack of the case of long data: small beside one record of it, so a walk that held the
/// data of a few records more shows.
const SMALL_SLACK: u64 = 32 * 1024;

/// The octets of the index of the retimed block: 8 for each record of both sides.
const BLOCK_INDEX: usize = 2 * BLOCK * size_of::<usize>();

/// Whether this process is the child of a case, after it ran its step, `<case>:<limit>` or
/// `every form`.
fn ran_as_child() -> bool {
    let Some((step, _)) = child_step() else {
        return false;
    };
    if let Some(lists) = step.strip_prefix("clones:") {
        let zones = small_zones(lists == "lists");
        report(peak_of(|| {
            let clones: Vec<Zones> = (0..CLONES).map(|_| zones.clone()).collect();
            assert_eq!(std::hint::black_box(clones).len(), CLONES);
        }));
        return true;
    }
    if step == "every form" {
        // The zone alone: a zone built and dropped before the step would give its memory back to
        // the step, which then shows nothing.
        let before = zone(1, &big(300, None));
        report(peak_of(|| {
            let forms = std::hint::black_box(before.transferable());
            assert_eq!(forms.len(), RECORDS + 3);
        }));
        return true;
    }
    let (case, limit) = step.split_once(':').unwrap();
    let limit: usize = limit.parse().unwrap();
    let (before, after) = versions(case);
    report(peak_of(|| {
        let walked = before.difference(&after, Owners::All, limit);
        std::hint::black_box(&walked);
        match case {
            "large set" => assert_eq!(walked.unwrap().deleted().len(), 1),
            _ => assert!(walked.is_ok() || walked == Err(DifferenceError::TooLarge)),
        }
    }));
    true
}

/// The peak of the step `case` at `limit`, in a child.
fn walk_peak(test: &str, case: &str, limit: usize) -> Option<u64> {
    in_a_child(test, &format!("{case}:{limit}"), &std::env::temp_dir())
}

/// One change in a set of 99,000 records, and a new lifetime of every record of it, each hold
/// less than the limit and [`SLACK`]. The control, the forms of the whole zone, raises the peak by
/// more than 4 MiB, so the measure sees a walk that would build them.
#[test]
fn the_walk_of_a_large_set_holds_no_more_than_its_limit() {
    const TEST: &str = "the_walk_of_a_large_set_holds_no_more_than_its_limit";
    if ran_as_child() || !can_measure() {
        return;
    }
    let Some(control) = in_a_child(TEST, "every form", &std::env::temp_dir()) else {
        return;
    };
    assert!(
        control >= 4 * 1024 * 1024,
        "the forms of {RECORDS} records raised the peak by {control}, so the measure does not \
         see them"
    );
    for case in ["large set", "every lifetime"] {
        let Some(peak) = walk_peak(TEST, case, LIMIT) else {
            return;
        };
        let bound = LIMIT as u64 + SLACK;
        assert!(
            peak <= bound,
            "the walk of {case} raised the peak by {peak}, past {bound}"
        );
    }
}

/// A walk at exactly the octets that a difference needs gives it and holds at most twice its
/// memory and its index. One octet less stops the walk, and the walk then held at most the index:
/// it kept no record. The cases: an addition of 50,000 records, whose limit is its octets, and a
/// block of 1,000 retimed records at one owner, whose limit is its octets and its index.
#[test]
fn a_walk_near_its_limit_holds_the_difference_and_no_more() {
    const TEST: &str = "a_walk_near_its_limit_holds_the_difference_and_no_more";
    if ran_as_child() || !can_measure() {
        return;
    }
    for (case, index) in [("large addition", 0), ("retimed block", BLOCK_INDEX)] {
        let (before, after) = versions(case);
        let difference = before.difference(&after, Owners::All, usize::MAX).unwrap();
        let needed = difference.wire_len() + index;
        assert!(
            before.difference(&after, Owners::All, needed).is_ok(),
            "{case}"
        );
        assert_eq!(
            before.difference(&after, Owners::All, needed - 1),
            Err(DifferenceError::TooLarge),
            "{case}"
        );
        let held = (difference.heap_size() + index) as u64;
        let Some(peak) = walk_peak(TEST, case, needed) else {
            return;
        };
        let bound = 2 * held + SLACK;
        assert!(
            peak <= bound,
            "the walk of {case} at its limit raised the peak by {peak}, past {bound}, for a \
             difference of {} octets that holds {held}",
            difference.wire_len()
        );
        let Some(refused) = walk_peak(TEST, case, needed - 1) else {
            return;
        };
        let bound = index as u64 + SLACK;
        assert!(
            refused <= bound,
            "the walk of {case} one octet below its limit raised the peak by {refused}, past \
             {bound}"
        );
        if case == "large addition" {
            assert!(
                peak > SLACK && peak >= held / 2,
                "the peak {peak} of a difference that holds {held} does not show it, so the \
                 measure cannot hold the bound"
            );
        }
    }
}

/// Thirty records of about 60,000 octets of data each, at one owner, that the version after keeps
/// as they are, while the serial moves: the walk compares each pair by its data, in its two
/// buffers, and gives a difference of the two SOA records alone. It holds no more than the two
/// buffers and a slack of 32 KiB, below one record of the owner. A walk that wrote the forms of the
/// owner to compare them, as one before the review did for its index, would hold 1.8 MB.
#[test]
fn a_walk_over_long_data_holds_its_two_buffers_and_no_more() {
    const TEST: &str = "a_walk_over_long_data_holds_its_two_buffers_and_no_more";
    if ran_as_child() || !can_measure() {
        return;
    }
    let (before, after) = versions("long data");
    let difference = before.difference(&after, Owners::All, usize::MAX).unwrap();
    assert!(difference.deleted().is_empty() && difference.added().is_empty());
    let longest = before
        .holds()
        .map(|record| record.rdata.wire_len())
        .max()
        .unwrap();
    assert!(longest > 59_000 && longest <= 65_535, "{longest}");
    let Some(peak) = walk_peak(TEST, "long data", difference.wire_len()) else {
        return;
    };
    let bound = BUFFERS + SMALL_SLACK;
    assert!(
        peak <= bound,
        "the walk over long data raised the peak by {peak}, past {bound}"
    );
}

/// How many copies of a set the steps of the count of the indexes hold at once.
const CLONES: usize = 1_000;

/// A set of [`MAX_ZONES`] small zones, each with its empty list where `lists` says so.
fn small_zones(lists: bool) -> Zones {
    let ids: Vec<ZoneId> = (0..MAX_ZONES)
        .map(|at| ZoneId::new(&format!("zone-{at}")).unwrap())
        .collect();
    let zones: Vec<Zone> = ids
        .iter()
        .enumerate()
        .map(|(at, id)| {
            Zone::read(
                id.clone(),
                Name::from_text(&format!("z{at}.example")).unwrap(),
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
            )
            .unwrap()
        })
        .collect();
    let set = Zones::new(zones, Served::Upstream).unwrap();
    if !lists {
        return set;
    }
    let starts: Vec<Published<'_>> = ids
        .iter()
        .map(|id| Published {
            id,
            how: Publish::Fresh(Fresh::Start),
        })
        .collect();
    set.with_published(&Zones::default(), &starts)
        .unwrap()
        .zones
}

/// The count of the tables that index the lists of a set, the map, the ids and the ordered set of
/// sizes, holds what a copy of them allocates (IX2P-004 of the plan pass). A copy of a set copies
/// those tables and shares every list and every zone. So a thousand copies of a set of 200 zones
/// with lists, less a thousand copies of the same set without, is a thousand copies of the tables.
/// The count holds at least that, and at most three times it. The control is the set without
/// lists, whose copies hold the zones, the index of the apexes and nothing of the lists.
#[test]
fn the_count_of_the_indexes_of_the_lists_holds_what_they_allocate() {
    const TEST: &str = "the_count_of_the_indexes_of_the_lists_holds_what_they_allocate";
    if ran_as_child() || !can_measure() {
        return;
    }
    let directory = std::env::temp_dir();
    let (Some(with), Some(without)) = (
        in_a_child(TEST, "clones:lists", &directory),
        in_a_child(TEST, "clones:none", &directory),
    ) else {
        return;
    };
    let zones = small_zones(true);
    let lists: usize = zones
        .iter()
        .filter_map(|zone| zones.differences(zone))
        .map(|list| list.heap_size())
        .sum();
    let counted = (zones.differences_heap_size() - lists) as u64;
    let measured = with.saturating_sub(without) / CLONES as u64;
    eprintln!("a copy of the indexes allocated {measured} octets, counted at {counted}");
    assert!(
        measured > 0 && measured <= counted && counted <= 3 * measured,
        "a copy of the indexes of the lists allocated {measured} octets, counted at {counted}"
    );
}
