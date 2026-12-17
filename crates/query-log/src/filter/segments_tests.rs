//! The filters on the rows of the segment log (`segments.rs`): each combination of filters takes
//! the rows that the database of today takes, and no bloom, dictionary or dictionary of clients
//! passes over a segment or a frame that holds a row of the filter.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dns_proto::Name;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rusqlite::{Connection, OpenFlags};

use super::segments::MATCHED_NAMES;
use super::{Filter, NameFilter, NamePart, Names, Values};
use crate::flow::Held;
use crate::frame::{self, Before, Body, IndexEntry, Read, Row};
use crate::index::{Dictionary, SegmentEntry};
use crate::segment::{Place, Sealed, entry};
use crate::testing as t;
use crate::writer::write_batch;
use crate::{
    Cursor, Kind, Live, PolicyState, Privacy, QueryFacts, QueryRow, Reader, Retention, Source,
    Switches, TelemetryStore,
};

/// The names of the rows, as a query names them: in mixed case, under and beside a zone, an
/// escaped dot in a label, and `%`, `_` and `\` in a label.
const NAMES: [&str; 10] = [
    "example.com",
    "A.Example.COM",
    "xexample.com",
    "b.a.example.com",
    "a\\.example.com",
    "50%_off.example.org",
    "back\\\\slash.example.org",
    "example.org",
    "example.com.example.org",
    "ample.com",
];

/// The zones and names that a filter of the name asks for, with a trailing dot or none.
const ASKED: [&str; 6] = [
    "example.com",
    "a.example.com.",
    "EXAMPLE.org",
    "com",
    "a\\.example.com",
    "50%_off.example.org",
];

/// The parts of a name that a filter asks for, `%`, `_` and `\` as plain characters.
const PARTS: [&str; 8] = ["exa", "%", "_", "\\", ".", "a.e", "ORG", "\\."];

fn clients() -> [Option<IpAddr>; 5] {
    [
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        Some(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped())),
        Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))),
        None,
    ]
}

const CLIENT_NAMES: [Option<&str>; 3] = [Some("laptop"), Some("phone"), None];
const GROUPS: [Option<&str>; 3] = [Some("kids"), Some("adults"), None];
const QTYPES: [u16; 3] = [1, 28, 0];
const RCODES: [u16; 4] = [0, 2, 3, 5];
const SOURCES: [Source; 4] = [
    Source::Cache,
    Source::Forwarded,
    Source::Blocked,
    Source::Local,
];
const POLICIES: [PolicyState; 3] = [
    PolicyState::Applied,
    PolicyState::Bypassed,
    PolicyState::Disabled,
];

fn pick<T: Copy>(rng: &mut StdRng, from: &[T]) -> T {
    from[rng.random_range(0..from.len())]
}

/// A row of random columns at `at`.
fn query(rng: &mut StdRng, at: i64) -> QueryRow {
    let named = rng.random_ratio(9, 10).then(|| pick(rng, &NAMES));
    t::row(QueryFacts {
        client: pick(rng, &clients()),
        client_name: pick(rng, &CLIENT_NAMES).map(t::client),
        client_group: pick(rng, &GROUPS).map(t::group),
        name: named.map(t::name),
        kind: match rng.random_ratio(1, 6) {
            true => Kind::Update,
            false => Kind::Query,
        },
        policy: pick(rng, &POLICIES),
        elapsed: std::time::Duration::from_micros(rng.random_range(0..2_000_000)),
        ..t::facts(
            at,
            pick(rng, &QTYPES),
            pick(rng, &RCODES),
            pick(rng, &SOURCES),
        )
    })
}

/// The rows of a frame from `rows`, with the ids from `first`, as the intake and the writer hold
/// them.
fn held(rows: &[QueryRow], first: u64) -> Vec<Held> {
    rows.iter()
        .zip(first..)
        .map(|(row, id)| {
            let mut held = Held::of(row, Privacy::STORE_ALL);
            held.id = id;
            held
        })
        .collect()
}

fn views(held: &[Held]) -> Vec<Row<'_>> {
    held.iter()
        .map(|row| row.view(Privacy::STORE_ALL))
        .collect()
}

/// A query log of today that holds `rows`, with ids from 1.
fn written(rows: &[QueryRow]) -> (tempfile::TempDir, Reader) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(telemetry);
    let privacy = Switches::default();
    privacy.set(Privacy::STORE_ALL);
    write_batch(
        &Connection::open(&path).unwrap(),
        rows,
        &privacy,
        &Live::default(),
    )
    .unwrap();
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    (
        dir,
        Reader {
            connection: connection.into(),
            privacy: std::sync::Arc::default(),
            live: std::sync::Arc::default(),
        },
    )
}

/// Some of `from`, one to three of them.
fn some_of<T: Copy>(rng: &mut StdRng, from: &[T]) -> Values<T> {
    let count = rng.random_range(1..=3);
    Values::new((0..count).map(|_| pick(rng, from)).collect()).unwrap()
}

/// A filter of the fields of `mask`, one bit each, with random values.
fn filter_of(rng: &mut StdRng, mask: u16) -> Filter {
    let bit = |n: u16| mask & (1 << n) != 0;
    let asked = Name::from_text(pick(rng, &ASKED)).unwrap();
    let whole = rng.random_bool(0.5);
    Filter {
        name: bit(0).then(|| match whole {
            true => NameFilter::exact(&asked),
            false => NameFilter::subtree(&asked).unwrap(),
        }),
        name_contains: bit(1).then(|| NamePart::new(pick(rng, &PARTS)).unwrap()),
        client: bit(2).then(|| pick(rng, &clients()[..4]).unwrap()),
        qtype: bit(3).then(|| some_of(rng, &QTYPES)),
        rcode: bit(4).then(|| some_of(rng, &RCODES)),
        failure: bit(5).then(|| rng.random_bool(0.5)),
        source: bit(6).then(|| some_of(rng, &SOURCES)),
        policy: bit(7).then(|| some_of(rng, &POLICIES)),
        group: bit(8).then(|| pick(rng, &GROUPS[..2]).unwrap().to_string()),
        client_name: bit(9).then(|| pick(rng, &CLIENT_NAMES[..2]).unwrap().to_string()),
    }
}

/// For each of the 1,024 combinations of the ten filters, with random values, the rows of a
/// frame that `Filter::matches` takes are the rows that the database of today gives for the same
/// filter. A control holds that the filters take some rows and leave others. Breaks: drop the
/// check of the labels of a subtree, and the escaped dot comes in; let `failure` take rcode 3.
#[test]
fn a_filter_matches_a_row_of_the_log_as_it_matches_the_row_in_the_database() {
    let mut rng = StdRng::seed_from_u64(0x6669_6c74);
    let rows: Vec<QueryRow> = (0..400).map(|n| query(&mut rng, 1_000 + n)).collect();
    let (_dir, reader) = written(&rows);
    let held = held(&rows, 1);
    let rows = views(&held);
    let mut narrowed = 0;
    for mask in 0..1024u16 {
        for _ in 0..3 {
            let filter = filter_of(&mut rng, mask);
            let page = reader
                .filtered(i64::MIN, i64::MAX, &filter, Cursor::Newest, 1000)
                .unwrap();
            let database: BTreeSet<u64> = page.rows.iter().map(|row| row.id as u64).collect();
            let log: BTreeSet<u64> = rows
                .iter()
                .filter(|row| filter.matches(row))
                .map(|row| row.id)
                .collect();
            assert_eq!(log, database, "{filter:?}");
            narrowed += usize::from(!log.is_empty() && log.len() < rows.len());
        }
    }
    assert!(
        narrowed > 500,
        "the filters take some rows and leave others: {narrowed}"
    );
}

/// The rows of a frame of `rows`, written and read back, and its entry of the index.
fn framed(rows: &[Row<'_>], number: u32) -> (Vec<u8>, IndexEntry) {
    let bytes = frame::write(number, &Body::Rows(rows.to_vec())).unwrap();
    let mut unpacked = Vec::new();
    let Ok(Read::Valid { header, body }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("a frame that write gave reads");
    };
    let entry = entry(0, &header, &body);
    (bytes, entry)
}

/// The sorted dictionary of the names of `rows`.
fn dictionary(rows: &[Row<'_>]) -> Dictionary {
    let names: BTreeSet<&str> = rows.iter().filter_map(|row| row.name).collect();
    let mut dictionary = Dictionary::default();
    names.into_iter().for_each(|name| dictionary.push(name));
    dictionary
}

/// Segments of a few frames of random rows, under random filters of every combination: wherever a
/// frame holds a row that `Filter::matches` takes, the union bloom of its segment, the names of
/// its dictionary (and of no dictionary, as for the open segment), its blooms and its dictionary
/// of clients all keep it. A control holds that each check passes something over. Breaks: check
/// the first candidate alone; take the client bloom of the first frame for the union; search a
/// subtree in the dictionary by its zone alone.
#[test]
fn a_bloom_or_a_dictionary_never_passes_over_a_frame_that_holds_a_row_of_the_filter() {
    let mut rng = StdRng::seed_from_u64(0x626c_6f6f);
    let mut passed = [0usize; 5];
    let mut id = 1;
    for _ in 0..60 {
        let frames: Vec<Vec<Held>> = (0..rng.random_range(1..5))
            .map(|_| {
                let count = rng.random_range(1..12);
                let rows: Vec<QueryRow> = (0..count).map(|n| query(&mut rng, n)).collect();
                let held = held(&rows, id);
                id += count as u64;
                held
            })
            .collect();
        let views: Vec<Vec<Row<'_>>> = frames.iter().map(|frame| views(frame)).collect();
        let entries: Vec<(Vec<u8>, IndexEntry)> = views
            .iter()
            .zip(1..)
            .map(|(rows, number)| framed(rows, number))
            .collect();
        let every: Vec<Row<'_>> = views.iter().flatten().cloned().collect();
        let names = dictionary(&every);
        let segment = SegmentEntry::of_sealed(&Sealed {
            place: Place::of_day(1_796_256_000_000, 1).unwrap(),
            number: 1,
            entries: entries.iter().map(|(_, entry)| entry.clone()).collect(),
            size: 0,
            damaged: false,
        });
        for mask in 0..1024u16 {
            let filter = filter_of(&mut rng, mask);
            let held = filter.names_of(Some(&names), &mut || false).unwrap();
            let open = filter.names_of(None, &mut || false).unwrap();
            let any = every.iter().any(|row| filter.matches(row));
            if any {
                assert!(filter.segment_holds(&segment), "{filter:?}");
                assert_ne!(held, Names::NoName, "{filter:?}");
            }
            passed[0] += usize::from(!filter.segment_holds(&segment));
            passed[1] += usize::from(held == Names::NoName);
            for ((bytes, entry), rows) in entries.iter().zip(&views) {
                let holds = rows.iter().any(|row| filter.matches(row));
                let mut unpacked = Vec::new();
                let header = frame::Header::parse(bytes).unwrap();
                let clients = match frame::read_where(
                    bytes,
                    0,
                    Before::default(),
                    &mut unpacked,
                    &|header, unpacked| {
                        let clients = frame::clients_of(header, unpacked).unwrap();
                        filter.clients_hold(&clients)
                    },
                )
                .unwrap()
                {
                    Some(Read::Valid { .. }) => true,
                    None => false,
                    Some(other) => panic!("{other:?}"),
                };
                assert_eq!(header.rows as usize, rows.len());
                if holds {
                    assert!(filter.frame_holds(entry, &held), "{filter:?}");
                    assert!(filter.frame_holds(entry, &open), "{filter:?}");
                    assert!(!filter.reads_clients() || clients, "{filter:?}");
                }
                passed[2] += usize::from(!filter.frame_holds(entry, &held));
                passed[3] += usize::from(!filter.frame_holds(entry, &open));
                passed[4] += usize::from(filter.reads_clients() && !clients);
            }
        }
    }
    assert!(passed.iter().all(|count| *count > 0), "{passed:?}");
}

/// A row named `name` with the id `id`.
fn named(id: u64, name: &str) -> Row<'_> {
    Row {
        name: Some(name),
        ..crate::reads::testing::row(id, 0, 1)
    }
}

/// A part of a name that 1,024 names of a dictionary hold gives each of them as a candidate, and
/// one more name gives none: no frame is passed over by its names, also the frame of the name
/// past the 1,024th. Break: stop the scan at the 1,024th match and keep those candidates.
#[test]
fn more_names_than_the_candidates_of_a_segment_pass_no_frame_over() {
    let filter = Filter {
        name_contains: NamePart::new("match"),
        ..Filter::default()
    };
    for count in [MATCHED_NAMES, MATCHED_NAMES + 1] {
        let names: Vec<String> = (0..count).map(|n| format!("n{n:05}.match.test.")).collect();
        let mut dictionary = Dictionary::default();
        dictionary.push("a.other.test.");
        names.iter().for_each(|name| dictionary.push(name));
        let found = filter.names_of(Some(&dictionary), &mut || false).unwrap();
        match &found {
            Names::Some(candidates) => assert_eq!(candidates.len(), MATCHED_NAMES),
            Names::Unknown => assert_eq!(count, MATCHED_NAMES + 1),
            other => panic!("{other:?}"),
        }
        assert_eq!(count == MATCHED_NAMES, matches!(found, Names::Some(_)));
        // The only row of the frame is of the last name of the dictionary.
        let last = names.last().unwrap();
        let (_, entry) = framed(&[named(1, last)], 1);
        assert!(filter.frame_holds(&entry, &found), "{count}");
        let (_, other) = framed(&[named(2, "a.other.test.")], 2);
        assert_eq!(
            filter.frame_holds(&other, &found),
            count > MATCHED_NAMES,
            "{count}: a frame of no match passes only past the bound"
        );
    }
}

/// A scan of a dictionary that the time of the page stops answers that it stopped, never that
/// no name matches, whatever name it had not reached. A scan of fewer names than one step does
/// not ask the time. Break: answer `NoName` where the time stops the scan.
#[test]
fn a_scan_that_the_time_stops_never_says_that_no_name_matches() {
    let mut dictionary = Dictionary::default();
    for n in 0..3000 {
        dictionary.push(&format!("n{n:05}.test."));
    }
    let filter = Filter {
        name_contains: NamePart::new("n02500"),
        ..Filter::default()
    };
    let mut asked = 0;
    let stopped = filter.names_of(Some(&dictionary), &mut || {
        asked += 1;
        true
    });
    assert_eq!(stopped, Err(super::segments::Stopped));
    assert_eq!(asked, 1, "the time is asked after the first step");
    let found = filter.names_of(Some(&dictionary), &mut || false).unwrap();
    assert!(matches!(found, Names::Some(ref candidates) if candidates.len() == 1));
    // A name alone needs no scan, and no dictionary.
    let exact = Filter {
        name: Some(NameFilter::exact(&Name::from_text("n02500.test").unwrap())),
        ..Filter::default()
    };
    let mut never = || panic!("a name alone asks no time");
    assert!(matches!(
        exact.names_of(Some(&dictionary), &mut never).unwrap(),
        Names::Some(_)
    ));
    let gone = Filter {
        name: Some(NameFilter::exact(&Name::from_text("n99999.test").unwrap())),
        ..Filter::default()
    };
    assert_eq!(
        gone.names_of(Some(&dictionary), &mut never).unwrap(),
        Names::NoName
    );
    assert!(matches!(
        gone.names_of(None, &mut never).unwrap(),
        Names::Some(_)
    ));
}

/// The candidates of `names` in an order of their own, so a search in parts and a search of one
/// dictionary compare.
fn sorted(names: Names) -> Names {
    match names {
        Names::Some(mut bits) => {
            bits.sort_unstable();
            Names::Some(bits)
        }
        other => other,
    }
}

/// A dictionary in parts, as the open segment publishes it, gives the names of one dictionary of
/// the same names, for each of the 1,024 combinations of the filters. The bound of the candidates
/// holds for the names of all the parts, and the time is asked at each step of the names across
/// the parts. Breaks: count the candidates of each part on its own; ask the time at each step of
/// a part alone.
#[test]
fn a_dictionary_in_parts_gives_the_names_of_one_dictionary() {
    let mut rng = StdRng::seed_from_u64(0x7061_7274);
    let rows: Vec<QueryRow> = (0..400).map(|n| query(&mut rng, n)).collect();
    let held = held(&rows, 1);
    let every = views(&held);
    let whole = dictionary(&every);
    let mut parts = vec![Dictionary::default(); 3];
    for at in 0..whole.len() {
        parts[rng.random_range(0..3)].push(whole.get(at));
    }
    assert!(parts.iter().all(|part| !part.is_empty()), "three parts");
    for mask in 0..1024u16 {
        let filter = filter_of(&mut rng, mask);
        let one = filter.names_of(Some(&whole), &mut || false).unwrap();
        let split = filter
            .names_of_parts(Some(parts.as_slice()), &mut || false)
            .unwrap();
        assert_eq!(sorted(split), sorted(one), "{filter:?}");
    }
    let filter = Filter {
        name_contains: NamePart::new("match"),
        ..Filter::default()
    };
    for count in [MATCHED_NAMES, MATCHED_NAMES + 1] {
        let mut parts = vec![Dictionary::default(); 3];
        for n in 0..count {
            parts[n % 3].push(&format!("n{n:05}.match.test."));
        }
        let found = filter
            .names_of_parts(Some(parts.as_slice()), &mut || false)
            .unwrap();
        match found {
            Names::Some(candidates) if count == MATCHED_NAMES => {
                assert_eq!(candidates.len(), count);
            }
            Names::Unknown if count > MATCHED_NAMES => {}
            other => panic!("{count}: {other:?}"),
        }
    }
    let mut parts = vec![Dictionary::default(); 3];
    for n in 0..1800 {
        parts[n / 600].push(&format!("n{n:05}.test."));
    }
    let mut asked = 0;
    let stopped = filter.names_of_parts(Some(parts.as_slice()), &mut || {
        asked += 1;
        true
    });
    assert_eq!(stopped, Err(super::segments::Stopped));
    assert_eq!(
        asked, 1,
        "the time is asked after the first step of the names"
    );
}
