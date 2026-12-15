//! The index that a read loads from a trailer, against the trailer as a start reads it: trailers
//! whose parts each read, with a valid CRC, and that each break one rule of the trailer. A read
//! gives no index from the trailer exactly where a start finds the trailer broken and seals the
//! segment again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::testing::{DAY, TestLog};
use super::trailer::sealed_index;
use crate::frame::{self, Body, FOOTER_BYTES, Footer, IndexEntry, Kind, TrailerPart};
use crate::index::INDEX_CACHE;
use crate::segment::{Footing, Place, Reading, Start, first, footing, segment_bytes, start};

/// A log of three segments: the first of three frames, the second of one, and an empty open one,
/// stopped. The trailers of the tests go on the first.
fn sample() -> TestLog {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..3 {
        let times: Vec<i64> = (0..10).map(|n| DAY + frame * 20_000 + n * 1_000).collect();
        log.wait(&times, &[1]);
        log.flush();
    }
    log.open_at(DAY + 100_000);
    log.wait(&[DAY + 100_000], &[1]);
    log.flush();
    log.open_at(DAY + 200_000);
    log.stop();
    log
}

/// The bytes before the trailer of the segment at `place`, and the entries of its index.
fn before_trailer(log: &TestLog, place: Place) -> (Vec<u8>, Vec<IndexEntry>) {
    let reading = Reading::open(&log.tree, &place.path()).unwrap().unwrap();
    let Footing::Valid(footer) = footing(&reading).unwrap() else {
        panic!("a sealed segment has a footer");
    };
    let entries = sealed_index(&reading, footer, first(&reading).unwrap())
        .unwrap()
        .unwrap()
        .entries;
    let bytes = std::fs::read(log.tree.path().join(place.path())).unwrap();
    let offset = usize::try_from(footer.offset).unwrap();
    (bytes[..offset].to_vec(), entries)
}

/// One trailer of a test: its parts, each with its frame number, the parts that its footer
/// names, and bytes between its parts and its footer.
struct Case {
    name: &'static str,
    parts: Vec<(u32, u32, Vec<&'static str>, Vec<IndexEntry>)>,
    footer_parts: Option<u32>,
    gap: usize,
}

/// The file of `prefix` with the trailer of `case`.
fn file(prefix: &[u8], case: &Case) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    for (number, first_name, names, entries) in &case.parts {
        let part = TrailerPart {
            first_name: *first_name,
            names: names.clone(),
            entries: entries.clone(),
        };
        bytes.extend(frame::write(*number, &Body::TrailerPart(part)).unwrap());
    }
    bytes.extend(std::iter::repeat_n(0u8, case.gap));
    let footer = Footer {
        offset: prefix.len() as u64,
        parts: case
            .footer_parts
            .unwrap_or(u32::try_from(case.parts.len()).unwrap()),
        damaged: false,
    };
    bytes.extend(footer.encode());
    assert_eq!(footer.encode().len(), FOOTER_BYTES);
    bytes
}

/// The trailers of the test, from the entries `index` of the segment: two that hold together,
/// and then one for each rule that a trailer can break.
fn cases(index: &[IndexEntry]) -> Vec<Case> {
    let last = index.last().unwrap().number;
    let names = vec!["a.example", "b.example", "c.example.org"];
    let whole = |entries: Vec<IndexEntry>| vec![(last + 1, 0, names.clone(), entries)];
    let rows: Vec<usize> = (0..index.len())
        .filter(|at| index[*at].kind == Kind::Rows)
        .collect();
    let (one, two) = (rows[0], rows[1]);
    let changed = |change: &dyn Fn(&mut Vec<IndexEntry>)| {
        let mut entries = index.to_vec();
        change(&mut entries);
        entries
    };
    // A part refuses its own entries out of their order, so these break it across two parts:
    // the first part ends with the frame `one`, and the second starts with the frame `two`.
    let split = |entries: Vec<IndexEntry>| {
        vec![
            (last + 1, 0, vec!["a.example"], entries[..two].to_vec()),
            (last + 2, 1, vec!["b.example"], entries[two..].to_vec()),
        ]
    };
    let case = |name, parts| Case {
        name,
        parts,
        footer_parts: None,
        gap: 0,
    };
    vec![
        case("whole", whole(index.to_vec())),
        case("two parts", split(index.to_vec())),
        case(
            "frames out of order across parts",
            split(changed(&|entries| {
                entries[two].number = entries[one].number
            })),
        ),
        case(
            "frames that overlap across parts",
            split(changed(&|entries| {
                entries[two].offset = entries[one].offset;
            })),
        ),
        case(
            "ids that do not rise across parts",
            split(changed(&|entries| {
                let rows = entries[two].last_id - entries[two].first_id;
                entries[two].first_id = entries[one].last_id;
                entries[two].last_id = entries[two].first_id + rows;
            })),
        ),
        case(
            "a frame past the trailer",
            whole(changed(&|entries| {
                let at = entries.len() - 1;
                entries[at].offset += 1_000_000;
            })),
        ),
        case(
            "no head first",
            whole(changed(&|entries| {
                entries.remove(0);
            })),
        ),
        case(
            "a head of another length",
            whole(changed(&|entries| entries[0].length -= 1)),
        ),
        case(
            "a first name out of its place",
            vec![(last + 1, 1, names.clone(), index.to_vec())],
        ),
        case(
            "names that do not rise across parts",
            vec![
                (last + 1, 0, vec!["b.example"], index[..2].to_vec()),
                (last + 2, 1, vec!["a.example"], index[2..].to_vec()),
            ],
        ),
        case(
            "parts that do not follow the frames",
            vec![(last, 0, names.clone(), index.to_vec())],
        ),
        Case {
            footer_parts: Some(2),
            ..case("a footer that names a part more", whole(index.to_vec()))
        },
        Case {
            gap: 16,
            ..case(
                "bytes between the parts and the footer",
                whole(index.to_vec()),
            )
        },
    ]
}

#[test]
fn a_read_gives_no_index_from_a_trailer_exactly_where_a_start_finds_it_broken() {
    let (prefix, index) = {
        let log = sample();
        let (_, place) = log.sealed[0];
        before_trailer(&log, place)
    };
    let mut broken = 0;
    for case in cases(&index) {
        let log = sample();
        let (_, place) = log.sealed[0];
        std::fs::write(log.tree.path().join(place.path()), file(&prefix, &case)).unwrap();
        let reading = Reading::open(&log.tree, &place.path()).unwrap().unwrap();
        let read = match footing(&reading).unwrap() {
            Footing::Valid(footer) => sealed_index(&reading, footer, first(&reading).unwrap())
                .unwrap()
                .map(|loaded| loaded.entries),
            _ => None,
        };
        drop(reading);
        let started = start(
            &log.tree,
            &Start {
                store: [7; 16],
                now: DAY + 300_000,
                covered: None,
                size_bound: segment_bytes(1024),
                bound: crate::frame::HeadBound::Unknown,
            },
        )
        .unwrap();
        let resealed = started.report.resealed.contains(&place.path());
        assert_eq!(
            read.is_none(),
            resealed,
            "{}: the read and the start agree",
            case.name
        );
        if let Some(entries) = read {
            assert_eq!(entries, index, "{}", case.name);
        }
        broken += usize::from(resealed);
    }
    assert_eq!(
        broken,
        cases(&index).len() - 2,
        "each case but the first two breaks a rule"
    );
}

/// The dictionary that a read loads from a trailer is the dictionary of the seal: the sorted
/// names of the rows of the segment, and across two parts the names of both. Break: drop the
/// names of the last part.
#[test]
fn the_dictionary_that_a_read_loads_is_the_dictionary_of_the_seal() {
    let log = sample();
    let (_, place) = log.sealed[0];
    let load = |log: &TestLog| {
        let reading = Reading::open(&log.tree, &place.path()).unwrap().unwrap();
        let Footing::Valid(footer) = footing(&reading).unwrap() else {
            panic!("a sealed segment has a footer");
        };
        sealed_index(&reading, footer, first(&reading).unwrap())
            .unwrap()
            .unwrap()
    };
    let loaded = load(&log);
    let mut expected: Vec<&str> = loaded
        .entries
        .iter()
        .filter(|entry| entry.kind == Kind::Rows)
        .flat_map(|entry| entry.first_id..=entry.last_id)
        .filter_map(|id| log.row_of(id).name)
        .collect();
    expected.sort_unstable();
    expected.dedup();
    let names = loaded.names.unwrap();
    let held: Vec<&str> = (0..names.len()).map(|at| names.get(at)).collect();
    assert_eq!(held, expected);
    assert!(expected.len() > 1);
    for name in &expected {
        assert!(names.contains(name));
    }
    assert!(!names.contains("z.example"));
    // A trailer of two parts gives the names of both.
    let (prefix, index) = before_trailer(&log, place);
    let two = cases(&index).swap_remove(1);
    assert_eq!(two.name, "two parts");
    std::fs::write(log.tree.path().join(place.path()), file(&prefix, &two)).unwrap();
    let names = load(&log).names.unwrap();
    assert_eq!(
        (0..names.len()).map(|at| names.get(at)).collect::<Vec<_>>(),
        ["a.example", "b.example"]
    );
}
