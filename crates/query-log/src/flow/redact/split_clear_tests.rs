//! The clear of a segment that one trailer cannot hold: its frames split into parts, each within
//! the bounds of a trailer, each frame in one part at its number, the ids of the parts apart, the
//! pinned frames in the first part, and the run of each part past the first.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use super::clear::{Cleared, Refused, clear_segment};
use crate::frame::{
    self, Before, Body, Entry, Gap, GapCause, Head, HeadBound, HourlyLists, IndexEntry, Kind, List,
    MAX_ENTRIES, Row, Run, TopLists,
};
use crate::rollup::Runs;
use crate::{Column, OneIn};

const STORE: [u8; 16] = [7; 16];
const T0: i64 = 1_796_256_000_000;
const PATH: &str = "log/2026/12/03/001.seg";

/// What a fixture puts at each frame past the head.
#[derive(Clone)]
pub(crate) enum Frame {
    /// A frame of `rows` rows with names of `name_bytes` bytes each, of distinct names.
    Rows { rows: u64, name_bytes: usize },
    /// A gap of the cause `cause`.
    Gap(GapCause),
    /// The hourly lists of an hour.
    Lists,
    /// A run of one in `n`.
    Run(u32),
}

/// A row of id `id` with a name of `bytes` bytes, distinct for each id, and a client.
fn row(id: u64, bytes: usize, names: &mut Vec<String>) -> Row<'static> {
    let mut name = format!("{id:08}.");
    name.extend(std::iter::repeat_n('a', bytes.saturating_sub(name.len())));
    let name: &'static str = Box::leak(name.into_boxed_str());
    names.push(name.to_owned());
    let mut row = crate::reads::testing::row(id, T0 + id as i64, 1);
    row.name = Some(name);
    row
}

/// The bytes of a segment of number `number` with a head and then `frames`, the rows with rising
/// ids from 1.
pub(crate) fn segment(number: u64, frames: &[Frame]) -> Vec<u8> {
    let mut bytes = frame::write(
        0,
        &Body::Head(Head {
            store: STORE,
            segment: number,
            opened_at: T0,
            bound: HeadBound::Open {
                hour: T0,
                policy: false,
            },
        }),
    )
    .unwrap();
    let mut id = 1;
    let mut names = Vec::new();
    for (n, kind) in frames.iter().enumerate() {
        let number = u32::try_from(n + 1).unwrap();
        let body = match kind {
            Frame::Rows { rows, name_bytes } => {
                let rows: Vec<Row<'static>> = (id..id + rows)
                    .map(|id| row(id, *name_bytes, &mut names))
                    .collect();
                id += rows.len() as u64;
                Body::Rows(rows)
            }
            Frame::Gap(cause) => Body::Gap(Gap {
                from_at: T0,
                to_at: T0 + 1_000,
                rows: None,
                cause: *cause,
            }),
            Frame::Lists => {
                let list = List {
                    entries: vec![Entry {
                        key: "kept.example",
                        count: 1,
                        blocked: 0,
                    }],
                    other: 0,
                    whole: true,
                };
                Body::HourlyLists(Box::new(HourlyLists {
                    hour: T0 + i64::from(number) * 3_600_000,
                    lists: TopLists {
                        names: list.clone(),
                        clients: list,
                        blocked: List {
                            entries: Vec::new(),
                            other: 0,
                            whole: true,
                        },
                    },
                }))
            }
            Frame::Run(n) => Body::Run(Run {
                first_id: id,
                one_in: OneIn::of(*n),
            }),
        };
        bytes.extend(frame::write(number, &body).unwrap());
    }
    bytes
}

/// Each valid frame of `bytes`, with its kind, its number and its body as owned facts: the ids of
/// its rows, and the run of a run frame.
struct Read {
    kind: Kind,
    number: u32,
    ids: Vec<u64>,
    run: Option<Run>,
    rows: Vec<(u64, u16)>,
}

fn read_frames(bytes: &[u8]) -> Vec<Read> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(bytes, at, Before::default(), &mut unpacked)
        else {
            break;
        };
        if header.kind != Kind::TrailerPart {
            let (ids, rows) = match &body {
                Body::Rows(rows) => (
                    rows.iter().map(|row| row.id).collect(),
                    rows.iter().map(|row| (row.id, row.qtype)).collect(),
                ),
                _ => (Vec::new(), Vec::new()),
            };
            found.push(Read {
                kind: header.kind,
                number: header.number,
                ids,
                run: match &body {
                    Body::Run(run) => Some(*run),
                    _ => None,
                },
                rows,
            });
        }
        at += header.frame_len();
    }
    found
}

/// The parts of `cleared`, the first one first, each written with the numbers from 100.
fn all_parts(cleared: &Cleared) -> Vec<(Vec<u8>, Vec<IndexEntry>)> {
    let mut parts = vec![(cleared.bytes.clone(), cleared.entries.clone())];
    for part in cleared.parts(PATH, STORE, 100..).unwrap() {
        parts.push((part.bytes, part.entries));
    }
    parts
}

/// Each part reads as a sealed segment: a footer and a trailer that read, with each frame of its
/// index, at most `MAX_ENTRIES`.
fn assert_sealed(bytes: &[u8], entries: &[IndexEntry]) {
    assert!(entries.len() <= MAX_ENTRIES);
    let root = tempfile::tempdir().unwrap();
    let tree =
        crate::durable::Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    tree.make_folders("log/2026/12/03").unwrap();
    std::fs::write(tree.path().join(PATH), bytes).unwrap();
    let known = crate::segment::survey(&tree).unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(
        known[0].shape,
        crate::segment::Shape::Sealed,
        "a part that reads sealed"
    );
    assert_eq!(
        known[0].rows,
        entries
            .iter()
            .map(|entry| u64::from(entry.rows))
            .sum::<u64>()
    );
}

/// Clear the names of the rows up to `line` of a segment of number 9 with `frames`.
fn clear(frames: &[Frame], column: Column) -> Result<Cleared, Refused> {
    let bytes = segment(9, frames);
    clear_segment(PATH, &bytes, (STORE, 9), u64::MAX, &[column], &[])
}

/// The rows frames of one row each, `count` of them.
fn single_rows(count: usize) -> Vec<Frame> {
    vec![
        Frame::Rows {
            rows: 1,
            name_bytes: 12,
        };
        count
    ]
}

/// One trailer holds a segment of one frame, and one of 2,048 entries with its head: no part
/// past the first. 2,049 entries give a second part of a head and one frame. Break: none of its
/// own, the bound of [`MAX_ENTRIES`].
#[test]
fn one_trailer_holds_a_segment_up_to_its_bound_and_two_parts_past_it() {
    for (frames, parts) in [(1, 1), (MAX_ENTRIES - 1, 1), (MAX_ENTRIES, 2)] {
        let cleared = clear(&single_rows(frames), Column::Name).unwrap();
        let all = all_parts(&cleared);
        assert_eq!(all.len(), parts, "{frames} frames");
        for (bytes, entries) in &all {
            assert_sealed(bytes, entries);
        }
        if parts == 2 {
            assert_eq!(all[0].1.len(), MAX_ENTRIES);
            assert_eq!(all[1].1.len(), 2, "a head and the last frame");
        }
    }
}

/// A segment of 5,000 frames, with hourly lists among them and past the fill point of the first
/// part, gaps of lost segments, and runs. Each valid frame is in one part at its number, each part
/// reads sealed with its frames in the order of their numbers, the first part holds each hourly
/// lists frame and each gap of a lost segment, the ids of the parts are apart and rise from part to
/// part, and no row keeps a name. Breaks: the first part writes its pinned frames first, out of the
/// order of the numbers; the parts past the first take every other frame.
#[test]
fn the_parts_hold_each_frame_once_with_the_pinned_frames_in_the_first() {
    let mut frames = Vec::new();
    for n in 0..5_000usize {
        frames.push(match n % 500 {
            7 => Frame::Lists,
            11 => Frame::Gap(GapCause::Lost),
            13 => Frame::Gap(GapCause::Dropped),
            17 => Frame::Run(1 + (n / 500) as u32),
            _ => Frame::Rows {
                rows: 2,
                name_bytes: 16,
            },
        });
    }
    let source = read_frames(&segment(9, &frames));
    let cleared = clear(&frames, Column::Name).unwrap();
    let all = all_parts(&cleared);
    assert!(all.len() >= 3, "{} parts", all.len());
    let mut numbers = BTreeSet::new();
    let mut last_ids: Option<u64> = None;
    for (n, (bytes, entries)) in all.iter().enumerate() {
        assert_sealed(bytes, entries);
        let read = read_frames(bytes);
        let order: Vec<u32> = read.iter().map(|frame| frame.number).collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted, "part {n} in the order of its numbers");
        let ids: Vec<u64> = read.iter().flat_map(|frame| frame.ids.clone()).collect();
        if let (Some(last), Some(first)) = (last_ids, ids.first()) {
            assert!(
                last < *first,
                "the ids of part {n} after those of the part before"
            );
        }
        last_ids = ids.last().copied().or(last_ids);
        for frame in &read {
            if n > 0 && frame.number <= 1 {
                continue;
            }
            assert!(numbers.insert(frame.number), "frame {} twice", frame.number);
            if matches!(frame.kind, Kind::HourlyLists) {
                assert_eq!(n, 0, "hourly lists in the first part");
            }
        }
    }
    // Each frame of the source, the head of the first part and the frames of the parts past it.
    let expected: BTreeSet<u32> = source.iter().map(|frame| frame.number).collect();
    assert_eq!(numbers, expected);
    let lost: Vec<u32> = read_frames(&all[0].0)
        .iter()
        .filter(|frame| frame.kind == Kind::Gap)
        .map(|frame| frame.number)
        .collect();
    assert!(
        lost.len() >= 10,
        "the gaps of lost segments stay in the first part"
    );
}

/// The rows of each part weigh as they weigh in the segment: each part past the first starts with
/// the run in effect at its first frame. Break: a part past the first gets no run frame.
#[test]
fn the_rows_of_each_part_keep_their_weights() {
    let mut frames = vec![Frame::Run(10)];
    frames.extend(single_rows(MAX_ENTRIES + 10));
    frames.push(Frame::Run(3));
    frames.extend(single_rows(MAX_ENTRIES));
    let weights = |bytes: &[u8]| -> Vec<(u64, u64)> {
        let mut runs = Runs::new();
        let mut found = Vec::new();
        for frame in read_frames(bytes) {
            if let Some(run) = frame.run {
                runs.apply(&run);
            }
            for (id, qtype) in frame.rows {
                let mut row = crate::reads::testing::row(id, T0, 1);
                row.qtype = qtype;
                found.push((id, runs.weight(&row)));
            }
        }
        found
    };
    let source = weights(&segment(9, &frames));
    let cleared = clear(&frames, Column::Client).unwrap();
    let mut split: Vec<(u64, u64)> = all_parts(&cleared)
        .iter()
        .flat_map(|(bytes, _)| weights(bytes))
        .collect();
    split.sort_unstable();
    assert_eq!(split, source);
    assert!(source.iter().any(|(_, weight)| *weight == 10));
    assert!(source.iter().any(|(_, weight)| *weight == 3));
}

/// A segment past the bound of the bytes of the names, which a clear of the client keeps: three
/// frames of 2,048 names of 1,024 bytes each, 6 MiB of names, in two parts. Break: none of its own.
#[test]
fn a_segment_past_the_bytes_of_its_names_splits_by_them() {
    let frames = vec![
        Frame::Rows {
            rows: 2_048,
            name_bytes: 1_024,
        };
        3
    ];
    let cleared = clear(&frames, Column::Client).unwrap();
    let all = all_parts(&cleared);
    assert_eq!(all.len(), 2);
    for (bytes, entries) in &all {
        assert_sealed(bytes, entries);
    }
    // A clear of the names leaves no name: one trailer holds it.
    assert!(clear(&frames, Column::Name).unwrap().rest.is_empty());
}

/// The head and the gaps of lost segments alone pass the bound of a trailer, as each such gap
/// stays in the first part: the clear refuses, and step 4 stalls with that reason. Break: none of
/// its own.
#[test]
fn gaps_of_lost_segments_that_alone_pass_the_bound_refuse_the_clear() {
    let mut frames = vec![Frame::Gap(GapCause::Lost); MAX_ENTRIES];
    frames.push(Frame::Rows {
        rows: 1,
        name_bytes: 12,
    });
    match clear(&frames, Column::Name) {
        Err(Refused::Failed(why)) => assert!(why.contains("gaps of lost segments"), "{why}"),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("cleared"),
    }
}

/// Hourly lists that pass the room of the first part move into a later part, and the clear counts
/// them: no row is lost.
#[test]
fn hourly_lists_past_the_room_of_the_first_part_move() {
    let mut frames = vec![Frame::Lists; MAX_ENTRIES + 5];
    frames.push(Frame::Rows {
        rows: 1,
        name_bytes: 12,
    });
    let cleared = clear(&frames, Column::Name).unwrap();
    assert!(cleared.moved_lists >= 7, "{}", cleared.moved_lists);
    let ids: Vec<u64> = all_parts(&cleared)
        .iter()
        .flat_map(|(bytes, _)| read_frames(bytes))
        .flat_map(|frame| frame.ids)
        .collect();
    assert_eq!(ids, [1]);
}
