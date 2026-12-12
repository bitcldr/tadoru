//! The most heap that the decode of one frame holds at once, by kind: a bound derived from the
//! item bounds of each kind and the sizes of the types that hold them, and a check of each kind
//! at its item bounds, valid and refused at its last byte. The bounded read of a segment holds
//! one decoded body at a time beside its buffers, and its bound takes this one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv6Addr};

use super::counts::{MAX_CORRECTIONS, MAX_GROUPS, MAX_KEYS};
use super::job::{DELETED_NAMES, JOB_REQUESTS, NAME_BYTES, WHO_BYTES};
use super::lists::MAX_ENTRIES as LIST_ENTRIES;
use super::trailer::{MAX_ENTRIES, MAX_NAMES};
use super::*;
use crate::bands::BANDS;
use crate::stats::peak_tests::most_of;
use crate::{BlockOrigin, PolicyState, Source};

/// The bytes of the table of the streams of a body and of the small kinds, whose decode holds
/// a few fixed fields: room for them beside the largest kind.
const SMALL: usize = 64 << 10;

/// The heap of the decode of a trailer part at its bounds: its names and its entries, each in a
/// vector made to its count.
const fn trailer_bound() -> usize {
    MAX_NAMES * size_of::<&str>() + MAX_ENTRIES * size_of::<IndexEntry>()
}

/// The heap of the decode of a body of rows at its bounds: the rows in a vector made to their
/// count, the codes of each row, and the three dictionaries of names, clients and texts, each
/// made to its count.
const fn rows_bound() -> usize {
    MAX_ROWS
        * (size_of::<Row<'_>>()
            + crate::MAX_ROW_CODES * size_of::<u16>()
            + size_of::<&str>()
            + size_of::<Client<'_>>()
            + 7 * size_of::<&str>())
}

/// The heap of the decode of counts at their bounds: the hours, the sets of counters and the
/// groups that join them, each in a vector made to its count, and the codes of every set, each
/// list made to its count.
const fn counts_bound() -> usize {
    MAX_GROUPS * (size_of::<i64>() + size_of::<Counters>() + size_of::<CountGroup>())
        + MAX_KEYS * size_of::<(u16, u64)>()
}

/// The heap of the decode of a seal at its bounds. Its corrections grow by a push, to twice
/// their count at most, with the hours and the samplings of their table. Each correction is a
/// clone of one scratch set, so the codes of the clones and those of the scratch each reach the
/// keys of the body at most.
const fn seal_bound() -> usize {
    size_of::<Seal>()
        + MAX_CORRECTIONS * (2 * size_of::<Correction>() + size_of::<i64>() + size_of::<Sampling>())
        + 2 * MAX_KEYS * size_of::<(u16, u64)>()
}

/// The heap of the decode of hourly or daily lists at their bounds: three lists of their most
/// entries, and the set of the keys of each that its check of order makes, each at twice.
const fn lists_bound() -> usize {
    3 * LIST_ENTRIES * 2 * (size_of::<Entry<'_>>() + 2 * size_of::<&str>())
}

/// The heap of the decode of a job at its bounds: its requests and those of the next job, each
/// with its words, and the names that it deleted, each owned. A job is the frame of a file of its
/// own magic and no segment holds one, so no case below makes one: its bound stays a fifth of
/// that of a trailer part.
const fn job_bound() -> usize {
    2 * JOB_REQUESTS * (256 + WHO_BYTES) + DELETED_NAMES * (size_of::<String>() + NAME_BYTES)
}

/// The most heap that the decode of one frame of any kind holds at once, from the bounds of
/// each kind. The trailer part is the largest.
pub(crate) const fn decoded_bound() -> usize {
    let mut most = trailer_bound();
    let others = [
        rows_bound(),
        counts_bound(),
        seal_bound(),
        lists_bound(),
        job_bound(),
    ];
    let mut n = 0;
    while n < others.len() {
        if others[n] > most {
            most = others[n];
        }
        n += 1;
    }
    most + SMALL
}

/// The most heap that the decode of the body of `frame` held, with its last unpacked byte set to
/// `last` where it is given, and what the decode gave: the kind and the counts of its items.
fn decode_heap(frame: &[u8], last: Option<u8>) -> (Result<(Kind, Vec<usize>), Refusal>, i64) {
    let header = Header::parse(frame).unwrap();
    let mut unpacked = Vec::new();
    wire::unpack(
        &frame[HEADER_BYTES..],
        header.unpacked_len as usize,
        &mut unpacked,
    )
    .unwrap();
    if let Some(byte) = last {
        let at = unpacked.len() - 1;
        unpacked[at] = byte;
    }
    most_of(|| decode_body(&header, &unpacked).map(|body| (body.kind(), items(&body))))
}

/// The counts of the items of `body` that the bounds of its kind limit.
fn items(body: &Body<'_>) -> Vec<usize> {
    let keys = |counters: &Counters| counters.types.len() + counters.rcodes.len();
    match body {
        Body::TrailerPart(part) => vec![part.names.len(), part.entries.len()],
        Body::Rows(rows) => vec![rows.len()],
        Body::Counts(groups) => vec![
            groups.len(),
            groups.iter().map(|group| keys(&group.counters)).sum(),
        ],
        Body::Seal(seal) => vec![
            seal.corrections.len(),
            keys(&seal.counters)
                + seal
                    .corrections
                    .iter()
                    .map(|correction| keys(&correction.counters))
                    .sum::<usize>(),
        ],
        Body::HourlyLists(lists) => vec![
            lists.lists.names.entries.len(),
            lists.lists.clients.entries.len(),
            lists.lists.blocked.entries.len(),
        ],
        _ => Vec::new(),
    }
}

/// The decode of `frame` refused at its last unpacked byte, and the most heap that it held. The
/// byte takes the first value that the decode refuses: a varint that runs past its stream, a
/// byte that no text holds, or a flag past its values.
fn refused_late(frame: &[u8]) -> (Refusal, i64) {
    [0x80, 0xff, 0x5a]
        .into_iter()
        .find_map(|byte| match decode_heap(frame, Some(byte)) {
            (Err(refusal), held) => Some((refusal, held)),
            (Ok(_), _) => None,
        })
        .expect("a change of the last byte that the decode refuses")
}

fn trailer_at_its_bounds() -> Vec<u8> {
    // Four digits of base 26 give 456,976 names, so each of the 262,144 is its own.
    let mut sorted: Vec<String> = (0..MAX_NAMES)
        .map(|n| {
            let letter = |place: usize| char::from(b'a' + (n / place % 26) as u8);
            [letter(17_576), letter(676), letter(26), letter(1)]
                .iter()
                .collect::<String>()
        })
        .collect();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 262_144, "the names of the trailer part");
    let entries = (0..MAX_ENTRIES)
        .map(|n| IndexEntry {
            kind: Kind::Gap,
            number: n as u32 + 1,
            offset: n as u64 * 200,
            length: 150,
            first_id: 0,
            last_id: 0,
            min_at: 0,
            max_at: 0,
            min_elapsed_us: 0,
            max_elapsed_us: 0,
            rows: 0,
            with_name: 0,
            with_client: 0,
            name_bloom: [0; NAME_BLOOM_BYTES],
            client_bloom: [0; BLOOM_BYTES],
            bands: [0; BANDS],
        })
        .collect();
    let part = TrailerPart {
        first_name: 0,
        names: sorted.iter().map(String::as_str).collect(),
        entries,
    };
    write(9, &Body::TrailerPart(part)).unwrap()
}

fn rows_at_their_bounds() -> Vec<u8> {
    let texts: Vec<[String; 9]> = (0..MAX_ROWS)
        .map(|n| std::array::from_fn(|column| format!("t{column}-{n}.example")))
        .collect();
    let rows: Vec<Row<'_>> = texts
        .iter()
        .enumerate()
        .map(|(n, text)| Row {
            id: n as u64 + 1,
            at: 1_796_256_000_000 + n as i64,
            elapsed_us: 1_000,
            qtype: 1,
            rcode: 0,
            answers: 1,
            source: Source::Blocked,
            dnssec: None,
            policy: PolicyState::Applied,
            block_origin: Some(BlockOrigin::Source),
            kind: crate::Kind::Query,
            authoritative: Some(false),
            extended_errors: Some((0..crate::MAX_ROW_CODES as u16).collect()),
            transport: None,
            name: Some(&text[0]),
            client: Some(Client {
                address: Some(IpAddr::V6(Ipv6Addr::from(n as u128 + 1))),
                name: Some(&text[1]),
                group: None,
            }),
            via: Some(IpAddr::V6(Ipv6Addr::from(n as u128 + 1))),
            upstream: Some(&text[2]),
            block_list: Some(&text[3]),
            block_rule: Some(&text[4]),
            block_name: Some(&text[5]),
            chain: Some(&text[6]),
            path: Some(&text[7]),
            block_group: None,
        })
        .collect();
    write(1, &Body::Rows(rows)).unwrap()
}

/// Counters with `keys` keys of types and of codes.
fn counters_of(keys: usize) -> Counters {
    let types = keys / 2;
    Counters {
        queries: keys as u64,
        types: (1..=types as u16).map(|code| (code, 1)).collect(),
        rcodes: (0..(keys - types) as u16).map(|code| (code, 1)).collect(),
        ..Counters::default()
    }
}

fn counts_at_their_bounds() -> Vec<u8> {
    let keys = MAX_KEYS / MAX_GROUPS;
    let groups = (0..MAX_GROUPS)
        .map(|n| CountGroup {
            hour: n as i64 * 3_600_000,
            counters: counters_of(keys),
        })
        .collect();
    write(2, &Body::Counts(groups)).unwrap()
}

fn seal_at_its_bounds() -> Vec<u8> {
    let keys = MAX_KEYS / (MAX_CORRECTIONS + 1);
    let seal = Seal {
        hour: (MAX_CORRECTIONS as i64 + 1) * 3_600_000,
        hours: 1,
        counters: counters_of(keys),
        devices: 1,
        percentiles: Some([1, 2, 3]),
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: Sampling::default(),
        origin: Some(0),
        early_parts: 0,
        lists: None,
        covers: None,
        corrections: (0..MAX_CORRECTIONS)
            .map(|hour| Correction {
                hour: hour as i64 * 3_600_000,
                counters: counters_of(keys),
                sampling: Sampling::default(),
            })
            .collect(),
    };
    write(3, &Body::Seal(Box::new(seal))).unwrap()
}

fn lists_at_their_bounds() -> Vec<u8> {
    let keys: Vec<String> = (0..3 * LIST_ENTRIES)
        .map(|n| format!("k{n}.example"))
        .collect();
    let list = |of: usize| List {
        entries: (0..LIST_ENTRIES)
            .map(|n| {
                let count = (LIST_ENTRIES - n) as u64 + 1;
                // Each question of an entry of the blocked names was blocked.
                let blocked = if of == 2 { count } else { 0 };
                Entry {
                    key: &keys[of * LIST_ENTRIES + n],
                    count,
                    blocked,
                }
            })
            .collect(),
        other: 0,
        whole: false,
    };
    let lists = HourlyLists {
        hour: 1_796_256_000_000,
        lists: TopLists {
            names: list(0),
            clients: list(1),
            blocked: list(2),
        },
    };
    write(4, &Body::HourlyLists(Box::new(lists))).unwrap()
}

/// Each kind whose decode can be large, at its item bounds: a trailer part of `MAX_NAMES` names
/// and `MAX_ENTRIES` entries, rows of `MAX_ROWS` with a client, every text and the most codes,
/// counts of `MAX_GROUPS` with `MAX_KEYS` keys, a seal of `MAX_CORRECTIONS` corrections with
/// `MAX_KEYS` keys, and lists of their most entries. Each decodes valid, then again refused at
/// its last unpacked byte, and each holds no more heap than the derived bound. Break: the
/// derived bound with no trailer part.
#[test]
fn each_kind_decodes_within_its_derived_bound() {
    let bound = decoded_bound() as i64;
    // The counts of the items of each case, at the bounds of its kind: the names and the entries
    // of the trailer part, the rows, the groups and their keys, the corrections and the keys of
    // the seal, and the entries of each of the three lists.
    let cases = [
        (
            Kind::TrailerPart,
            trailer_at_its_bounds(),
            vec![262_144, 2_048],
        ),
        (Kind::Rows, rows_at_their_bounds(), vec![4_096]),
        (Kind::Counts, counts_at_their_bounds(), vec![1_024, 65_536]),
        (Kind::Seal, seal_at_its_bounds(), vec![1_024, 64_575]),
        (
            Kind::HourlyLists,
            lists_at_their_bounds(),
            vec![1_000, 1_000, 1_000],
        ),
    ];
    let mut largest = 0;
    for (kind, frame, counts) in &cases {
        let (valid, held) = decode_heap(frame, None);
        assert_eq!(valid, Ok((*kind, counts.clone())));
        let (late, held_late) = refused_late(frame);
        println!("{kind:?}: {held} bytes valid, {held_late} bytes refused late ({late:?})");
        assert!(held > 0 && held <= bound, "{kind:?} held {held} of {bound}");
        assert!(held_late <= bound, "{kind:?} held {held_late} of {bound}");
        largest = largest.max(held);
    }
    // The trailer part at its bounds holds its names alone in 4 MiB.
    let (_, trailer) = decode_heap(&cases[0].1, None);
    assert!(
        trailer >= (MAX_NAMES * size_of::<&str>()) as i64,
        "{trailer}"
    );
    println!(
        "D: the derived bound {bound}, the most measured {largest}; trailer {}, rows {}, counts {}, seal {}, lists {}, job {}",
        trailer_bound(),
        rows_bound(),
        counts_bound(),
        seal_bound(),
        lists_bound(),
        job_bound()
    );
}
