//! The read of the frames of a segment a frame at a time, against the read of the whole file as
//! its model: the same states at the same places, the same frames and the same end, on random
//! files and on named cases of damage. Also the heap of the read at the largest frames, the
//! capacity of each buffer that it keeps, a read that fails in the middle of a segment at a start
//! and in the hourly lists, the size at the open, and the hold of a segment that goes while it
//! reads.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rustix::io::Errno;

use super::bench::{Bench, in_the_log, in_the_seals, same, segment_paths};
use super::close::{Closed, Log, LogFault, Rollups};
use super::frames::{
    Checked, Scan, Segment, frames_checked, frames_read, hourly_lists, walk_frames,
};
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::lists::OwnedLists;
use super::start::{Found, StartError};
use super::{DAY_MS, HOUR_MS, MonthFile, Months, month_of, month_path, read_month};
use crate::OneIn;
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::flow::testing::free;
use crate::frame::decode_bound_tests::decoded_bound;
use crate::frame::{
    self, After, Before, Body, Budget, CRC_AT, CountGroup, Counters, Entry, Gap, GapCause, Header,
    HourlyLists, Kind, List, MAX_FRAME, MAX_ROWS, MAX_UNPACKED, Magic, Position, Refusal, Sampling,
    Seal, State, TopLists, crc_for,
};
use crate::segment::{Frames, WINDOW_BYTES, read_hooks};
use crate::stats::peak_tests::most_of;

const MINUTE: i64 = 60_000;
const MIB: usize = 1 << 20;

/// The path of the one segment of most cases.
const PATH: &str = "log/2026/12/12/001.seg";

/// The most heap of a bounded read: the frame at its place and a candidate, each up to
/// `MAX_FRAME`, their two unpacked bodies, a window, one decoded body at the bound of its kind,
/// and 64 KiB for the small parts of the read and of its callback.
///
/// A start can hold two reads at once. Its read of a segment calls a close in its callback, while
/// it holds its frame, their bodies and the decoded body that the callback takes. Where that close
/// writes the daily lists that a day owes, `hourly_lists` reads the segments of their hourly lists
/// with a second read. That read ends before the close returns, and a close runs no other one. So
/// a start holds at most twice this bound, about 57.4 MiB.
pub(crate) const fn bound() -> usize {
    2 * MAX_FRAME + 2 * MAX_UNPACKED + WINDOW_BYTES + decoded_bound() + (64 << 10)
}

fn store() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, tree)
}

/// The file at `path` of `tree` on the disk.
fn on_disk(tree: &Tree, path: &str) -> PathBuf {
    tree.path().join(path)
}

/// Write `parts` as the file at `path` of `tree`, one after the other, so a large file is never
/// held whole. The place of each part.
fn put_parts(tree: &Tree, path: &str, parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<usize> {
    use std::io::Write;
    let file = on_disk(tree, path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let mut out = std::fs::File::create(&file).unwrap();
    let mut places = Vec::new();
    let mut at = 0;
    for part in parts {
        places.push(at);
        at += part.len();
        out.write_all(&part).unwrap();
    }
    out.sync_all().unwrap();
    places
}

fn put(tree: &Tree, bytes: &[u8]) {
    put_parts(tree, PATH, [bytes.to_vec()]);
}

fn gap(number: u32) -> Vec<u8> {
    frame::write(
        number,
        &Body::Gap(Gap {
            from_at: 1,
            to_at: 2,
            rows: None,
            cause: GapCause::Lost,
        }),
    )
    .unwrap()
}

/// `frame` with the CRC that its bytes hold now.
fn crc_again(mut frame: Vec<u8>) -> Vec<u8> {
    let crc = crc_for(&frame).unwrap();
    frame[CRC_AT..CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// `frame` with a byte of its body changed, so its CRC fails at its full length.
fn bad_crc(mut frame: Vec<u8>) -> Vec<u8> {
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    frame
}

/// A gap frame of version 2, of a kind that this build does not know, with its CRC.
fn later() -> Vec<u8> {
    let mut frame = gap(9);
    frame[4..6].copy_from_slice(&900u16.to_le_bytes());
    frame[6..8].copy_from_slice(&2u16.to_le_bytes());
    frame[8..12].copy_from_slice(&120u32.to_le_bytes());
    frame.splice(104..104, [0xAB; 16]);
    crc_again(frame)
}

/// `len` letters of `rng`, of 64 kinds, which zstd packs to about three quarters.
fn letters(rng: &mut StdRng, len: usize) -> String {
    const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    (0..len)
        .map(|_| char::from(ALPHABET[rng.random_range(0..64)]))
        .collect()
}

/// A frame of 4,096 rows whose paths are `path` letters long, numbered 1 with ids from 1, from 10
/// minutes after `hour`.
fn rows_frame(seed: u64, path: usize, hour: i64) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let paths: Vec<String> = (0..MAX_ROWS).map(|_| letters(&mut rng, path)).collect();
    let rows: Vec<frame::Row<'_>> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| {
            let id = n as u64 + 1;
            let mut row = crate::reads::testing::row(id, hour + 10 * MINUTE + n as i64, 1);
            row.path = Some(path);
            row
        })
        .collect();
    frame::write(1, &Body::Rows(rows)).unwrap()
}

/// The frame of rows at the largest size that a frame of rows of these paths takes: it unpacks
/// to near `MAX_UNPACKED`. Made once.
fn largest() -> &'static [u8] {
    static LARGEST: OnceLock<Vec<u8>> = OnceLock::new();
    LARGEST.get_or_init(|| rows_frame(7, 1_200, DAY))
}

/// The same, of rows two hours later. Made once.
fn largest_later() -> &'static [u8] {
    static LATER: OnceLock<Vec<u8>> = OnceLock::new();
    LATER.get_or_init(|| rows_frame(8, 1_200, DAY + 2 * HOUR_MS))
}

/// `frame`, a frame of 4,096 rows, as the frame `number` whose ids follow those of `before`
/// frames like it.
fn renumbered(frame: &[u8], number: u32, before: u64) -> Vec<u8> {
    let mut frame = frame.to_vec();
    let first = before * MAX_ROWS as u64 + 1;
    frame[28..32].copy_from_slice(&number.to_le_bytes());
    frame[32..40].copy_from_slice(&first.to_le_bytes());
    frame[40..48].copy_from_slice(&(first + MAX_ROWS as u64 - 1).to_le_bytes());
    crc_again(frame)
}

/// `frame` with its CRC holding, but a rule of its body failing after the whole unpack: its
/// least time is past the time of its first rows.
fn fails_late(frame: &[u8]) -> Vec<u8> {
    let mut frame = frame.to_vec();
    let min_at = i64::from_le_bytes(frame[48..56].try_into().unwrap()) + 1;
    frame[48..56].copy_from_slice(&min_at.to_le_bytes());
    crc_again(frame)
}

/// The length and the unpacked length of `frame`.
fn lengths(frame: &[u8]) -> (usize, usize) {
    let header = Header::parse(frame).unwrap();
    (header.frame_len(), header.unpacked_len as usize)
}

/// What a state is, with the kind and the number of a valid frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Valid(Kind, u32),
    Unsupported(u16),
    TornTail,
    Corrupt(Refusal, After),
}

fn judge(state: &State<'_>) -> (Seen, Option<Header>) {
    match state {
        State::Valid { header, .. } => (Seen::Valid(header.kind, header.number), Some(*header)),
        State::Unsupported(envelope) => (Seen::Unsupported(envelope.version), None),
        State::TornTail => (Seen::TornTail, None),
        State::Corrupt { refusal, after } => (Seen::Corrupt(*refusal, *after), None),
    }
}

/// Each state of a scan of a file of `len` bytes from its first frame, by `state`, with one
/// budget, as the scan of the rollups goes: on at a valid frame and at damage with a frame
/// after it, and to the end at anything else.
fn steps(
    len: usize,
    mut state: impl FnMut(usize, Before, &mut Budget) -> (Seen, Option<Header>),
) -> Vec<(usize, Seen)> {
    let mut budget = Budget::of_len(len);
    let mut before = Before::default();
    let (mut at, mut out) = (0, Vec::new());
    while at < len {
        let (seen, header) = state(at, before, &mut budget);
        out.push((at, seen));
        match (seen, header) {
            (Seen::Valid(..), Some(header)) => {
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                }
                at += header.frame_len();
            }
            (Seen::Corrupt(_, After::Frame(next)), _) => at = next,
            _ => break,
        }
    }
    out
}

fn whole_steps(file: &[u8]) -> Vec<(usize, Seen)> {
    steps(file.len(), |at, before, budget| {
        let mut unpacked = Vec::new();
        judge(&frame::state(file, at, before, &mut unpacked, budget))
    })
}

fn file_steps(tree: &Tree, path: &str) -> Vec<(usize, Seen)> {
    let mut frames = Frames::open(tree, path).unwrap().unwrap();
    steps(frames.size(), |at, before, budget| {
        let mut unpacked = Vec::new();
        judge(&frames.state(at, before, &mut unpacked, budget).unwrap())
    })
}

/// The frames that the read of the whole file gives, and how it went.
fn model(file: &[u8]) -> (Vec<(u32, String)>, Checked) {
    let mut frames = Vec::new();
    let checked = frames_checked(file, &mut |number, body| {
        frames.push((number, format!("{body:?}")));
    });
    (frames, checked)
}

/// The frames that the read of the file at `path` a frame at a time gives, and how it went.
fn bounded(tree: &Tree, path: &str) -> (Vec<(u32, String)>, Checked) {
    let mut frames = Vec::new();
    let checked = frames_read(tree, path, &mut |number, body| {
        frames.push((number, format!("{body:?}")));
        ControlFlow::Continue(())
    })
    .unwrap()
    .unwrap();
    (frames, checked)
}

/// Read `file` both ways, and hold that each state, each frame and the end are the same. The
/// states, and how the read went.
fn agreed(file: &[u8]) -> (Vec<(usize, Seen)>, Checked) {
    let (_root, tree) = store();
    put(&tree, file);
    let states = whole_steps(file);
    assert_eq!(file_steps(&tree, PATH), states, "the states of the file");
    let (frames, checked) = model(file);
    assert_eq!(bounded(&tree, PATH), (frames, checked.clone()));
    (states, checked)
}

const fn whole(passed: u32, torn: bool) -> Checked {
    Checked {
        scan: Scan::Whole,
        passed,
        torn,
    }
}

/// A random file of the pieces that damage makes, each placed after the one before: valid frames
/// of two kinds, frames whose CRC fails, frames cut before their end, junk, runs of zeros, false
/// magics, a frame inside another, frames of a later version, runs of candidates that use the
/// budget up, and runs of zeros that put the next piece near the edge of a window.
fn random_file(rng: &mut StdRng) -> Vec<u8> {
    let mut file = Vec::new();
    let mut number = 0u32;
    let mut next = || {
        number += 1;
        number
    };
    let target = rng.random_range(1..(1 << 20));
    // A run of candidates that can spend the budget is slow to check, so a file holds one at most.
    let mut spender = rng.random_bool(0.2);
    while file.len() < target {
        match rng.random_range(0..12) {
            0 | 1 => file.extend(gap(next())),
            2 => file.extend(bad_crc(gap(next()))),
            3 => {
                let frame = gap(next());
                let cut = rng.random_range(1..frame.len());
                file.extend_from_slice(&frame[..cut]);
            }
            4 => {
                let len = rng.random_range(1..5_000);
                file.extend((0..len).map(|_| rng.random::<u8>()));
            }
            5 => {
                let len = rng.random_range(1..2 * WINDOW_BYTES);
                file.resize(file.len() + len, 0);
            }
            6 => {
                let magic = [Magic::Log, Magic::Rollups, Magic::Job][rng.random_range(0..3)];
                file.extend(magic.bytes());
                let len = rng.random_range(0..200);
                file.extend((0..len).map(|_| rng.random::<u8>()));
            }
            7 => {
                let mut outer = gap(next());
                let inner = gap(next());
                let at = rng.random_range(1..outer.len());
                outer.splice(at..at, inner);
                file.extend(outer);
            }
            8 => file.extend(later()),
            9 if std::mem::take(&mut spender) => {
                // Candidates 16 KiB or less apart, each claiming 256 KiB that the file holds:
                // their checks can spend the budget of the file, but not that of one window.
                let mut candidate = gap(0)[..32].to_vec();
                candidate[8..12].copy_from_slice(&32u32.to_le_bytes());
                candidate[12..16].copy_from_slice(&(256u32 << 10).to_le_bytes());
                file.extend(bad_crc(gap(next())));
                for _ in 0..rng.random_range(1..80) {
                    file.extend_from_slice(&candidate);
                    file.resize(file.len() + rng.random_range(0..16 << 10), 0xEE);
                }
                file.resize(file.len() + (256 << 10), 0xEE);
            }
            9 | 10 => {
                let pad = WINDOW_BYTES - rng.random_range(0..8);
                file.resize(file.len() + pad, 0);
                file.extend(gap(next()));
            }
            _ => {
                let frame = gap(next());
                file.extend(bad_crc(frame));
                file.resize(file.len() + rng.random_range(0..3 * WINDOW_BYTES), 0);
            }
        }
    }
    if rng.random_bool(0.3) {
        file.extend((0..rng.random_range(1..100)).map(|_| rng.random::<u8>()));
    }
    file
}

/// On random files of every piece of damage, the read a frame at a time gives the states, the
/// frames and the end of the read of the whole file. Breaks: judge a torn tail on the window and
/// not to the end of the file, a budget for each window, windows that do not overlap by 3 bytes,
/// and a place of the look ahead in the window and not in the file. Each fails on this seed.
#[test]
fn the_bounded_read_gives_the_frames_of_the_whole_read() {
    let mut rng = StdRng::seed_from_u64(0x15d1);
    let mut ends = std::collections::BTreeSet::new();
    for _ in 0..120 {
        let file = random_file(&mut rng);
        let (states, checked) = agreed(&file);
        ends.insert(format!("{:?}", states.last().map(|(_, seen)| seen)));
        ends.insert(format!("{:?}", checked.scan));
    }
    // The files reach each end of a read.
    for end in [
        "TornTail",
        "Unsupported",
        "Unknown",
        "Nothing",
        "Whole",
        "Incomplete",
    ] {
        assert!(ends.iter().any(|one| one.contains(end)), "{end}: {ends:?}");
    }
}

/// Each named case of damage, with its states and its end by hand, read both ways alike.
/// Breaks: judge a torn tail on the window, and windows that do not overlap by 3 bytes.
#[test]
fn each_named_case_of_damage_reads_as_its_figures() {
    let g0 = gap(0);
    let len = g0.len();
    let crc = |at| (at, Seen::Corrupt(Refusal::Crc, After::Nothing));
    // A frame of its full length whose CRC fails, and zeros after it: a torn tail.
    let file = [g0.clone(), bad_crc(gap(1)), vec![0; 100]].concat();
    let (states, checked) = agreed(&file);
    assert_eq!(
        states,
        [(0, Seen::Valid(Kind::Gap, 0)), (len, Seen::TornTail)]
    );
    assert_eq!(checked, whole(0, true));
    // The same with a valid frame after it: damage, and the read goes on.
    let file = [g0.clone(), bad_crc(gap(1)), gap(2)].concat();
    let (states, checked) = agreed(&file);
    assert_eq!(
        states,
        [
            (0, Seen::Valid(Kind::Gap, 0)),
            (len, Seen::Corrupt(Refusal::Crc, After::Frame(2 * len))),
            (2 * len, Seen::Valid(Kind::Gap, 2)),
        ]
    );
    assert_eq!(checked, whole(1, false));
    // The same with junk after it, and no magic: damage at the end.
    let file = [g0.clone(), bad_crc(gap(1)), vec![7; 50]].concat();
    let (states, checked) = agreed(&file);
    assert_eq!(states, [(0, Seen::Valid(Kind::Gap, 0)), crc(len)]);
    assert_eq!(checked, whole(1, false));
    // A frame cut before its end: a torn tail.
    let file = [g0.clone(), gap(1)[..60].to_vec()].concat();
    let (states, _) = agreed(&file);
    assert_eq!(states[1], (len, Seen::TornTail));
    // A false magic with a bogus envelope in junk after damage, then a valid frame.
    let mut junk = Magic::Log.bytes().to_vec();
    junk.extend([0xEE; 40]);
    let file = [bad_crc(gap(0)), junk.clone(), gap(1)].concat();
    let (states, _) = agreed(&file);
    assert_eq!(
        states[0],
        (
            0,
            Seen::Corrupt(Refusal::Crc, After::Frame(len + junk.len()))
        )
    );
    // A frame inside another: the outer one is damage, and the read goes on at the inner one.
    let mut outer = gap(0);
    outer.splice(50..50, gap(1));
    let (states, _) = agreed(&outer);
    assert_eq!(states[0].1, Seen::Corrupt(Refusal::Crc, After::Frame(50)));
    assert_eq!(states[1], (50, Seen::Valid(Kind::Gap, 1)));
    // Candidates that use the budget up: nothing past the damage is known.
    let mut file = bad_crc(gap(0));
    let mut candidate = gap(0)[..32].to_vec();
    candidate[8..12].copy_from_slice(&32u32.to_le_bytes());
    candidate[12..16].copy_from_slice(&(1u32 << 20).to_le_bytes());
    while file.len() < 4 << 20 {
        file.extend_from_slice(&candidate);
        file.resize(file.len() + (64 << 10) - 32, 0xEE);
    }
    let (states, checked) = agreed(&file);
    assert_eq!(
        states,
        [(0, Seen::Corrupt(Refusal::Budget, After::Unknown))]
    );
    assert_eq!(
        checked.scan,
        Scan::Incomplete("it holds frames past the budget of its scan")
    );
    // A frame of a later version after damage: the read ends there, not whole.
    let file = [g0.clone(), bad_crc(gap(1)), later()].concat();
    let (states, checked) = agreed(&file);
    assert_eq!(states[2], (2 * len, Seen::Unsupported(2)));
    assert_eq!(
        checked.scan,
        Scan::Incomplete("it holds a frame of a later version")
    );
    // The magic of the next frame across the edge of the first window of the look ahead, which
    // starts at the byte after the damaged frame: k bytes of it in that window.
    for k in 1..=3 {
        let at = 1 + WINDOW_BYTES - k;
        let mut file = bad_crc(gap(0));
        file.resize(at, 0);
        file.extend(gap(1));
        let (states, _) = agreed(&file);
        assert_eq!(
            states[0],
            (0, Seen::Corrupt(Refusal::Crc, After::Frame(at))),
            "k {k}"
        );
    }
    // A frame of its full length whose CRC fails, zeros past one window, then one byte that is
    // not zero, with no magic: damage at the end, by the rule of the bytes after the frame.
    let mut file = [g0.clone(), bad_crc(gap(1))].concat();
    file.resize(file.len() + WINDOW_BYTES + 10, 0);
    file.push(1);
    let (states, checked) = agreed(&file);
    assert_eq!(states, [(0, Seen::Valid(Kind::Gap, 0)), crc(len)]);
    assert_eq!(checked, whole(1, false));
    // Zeros from the place of a frame past one window, then one byte that is not zero: damage at
    // the end, by the rule of the bytes from that place.
    let mut file = g0.clone();
    file.resize(len + WINDOW_BYTES + 10, 0);
    file.push(1);
    let (states, checked) = agreed(&file);
    assert_eq!(
        states,
        [
            (0, Seen::Valid(Kind::Gap, 0)),
            (len, Seen::Corrupt(Refusal::Magic, After::Nothing))
        ]
    );
    assert_eq!(checked, whole(1, false));
    // The same zeros to the end: a torn tail.
    let mut file = g0.clone();
    file.resize(len + WINDOW_BYTES + 10, 0);
    let (states, checked) = agreed(&file);
    assert_eq!(states[1], (len, Seen::TornTail));
    assert_eq!(checked, whole(0, true));
}

/// A segment of 64 MiB of frames of rows at the largest size, numbered from 1 after a gap frame
/// 0, and the places of its frames.
fn largest_segment(tree: &Tree, path: &str, mib: usize) -> Vec<usize> {
    let frame = largest();
    let count = mib * MIB / frame.len();
    let frames = (0..count).map(|n| renumbered(frame, n as u32 + 1, n as u64));
    put_parts(tree, path, std::iter::once(gap(0)).chain(frames))
}

/// The read of a segment of 64 MiB of the largest frames holds at most the bound of the read,
/// and at least one frame and its body, so the case reads what it means to. Break: read the
/// file whole.
#[test]
fn the_read_of_a_segment_holds_two_frames_at_most() {
    let (_root, tree) = store();
    let places = largest_segment(&tree, PATH, 64);
    let (frame, unpacked) = lengths(largest());
    let (read, most) = most_of(|| {
        let mut count = 0;
        let checked = frames_read(&tree, PATH, &mut |_, _| {
            count += 1;
            ControlFlow::Continue(())
        });
        (checked.unwrap().unwrap(), count)
    });
    assert_eq!(read, (whole(0, false), places.len()));
    let most = usize::try_from(most).unwrap();
    println!("the read held {most} bytes, of a bound of {}", bound());
    assert!(most <= bound(), "{most} of {}", bound());
    assert!(most >= frame + unpacked, "{most}");
}

/// A log that takes no write: a start on these stores closes nothing.
struct NoWrites {
    tree: Tree,
}

impl Log for NoWrites {
    fn append(&mut self, _: &Body<'_>) -> Result<Position, LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        None
    }
}

/// The most heap of a start of the rollups on a store of segment 1 at `path` and a month file of
/// one seal that covers its frame `last`: the start reads every frame and counts none.
fn start_heap(tree: Tree, last: u32, now: i64) -> i64 {
    let hour = now - 2 * HOUR_MS;
    let (year, month) = month_of(hour);
    let found = read_month(&tree, year, month).unwrap();
    let mut file = MonthFile::open(&tree, year, month, found.as_ref()).unwrap();
    let seal = Seal {
        hour,
        hours: 1,
        counters: Counters::default(),
        devices: 1,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: Sampling::default(),
        origin: Some(hour),
        early_parts: 0,
        lists: None,
        covers: Some(Position {
            segment: 1,
            frame: last,
        }),
        corrections: Vec::new(),
    };
    file.append(&Body::Seal(Box::new(seal))).unwrap();
    file.sync().unwrap();
    drop(file);
    let found = Found::read(&tree).unwrap();
    let segments = vec![Segment {
        number: 1,
        path: PATH.to_owned(),
    }];
    let mut log = NoWrites { tree };
    let (rollups, most) =
        most_of(|| Rollups::start(found, segments, now, OPEN_HOUR, 400, &mut log).unwrap());
    assert!(!rollups.replaying());
    most
}

/// A start of the rollups on a segment of 64 MiB of the largest frames, with no trailer, and a
/// seal that covers its last frame, rises over the same start on a segment of one frame by at
/// most the bound of the read. Break: read the file whole.
#[test]
fn the_start_of_the_rollups_rises_two_frames_at_most() {
    let now = DAY + 2 * HOUR_MS;
    let (_large, tree) = store();
    let places = largest_segment(&tree, PATH, 64);
    let large = start_heap(tree, u32::try_from(places.len() - 1).unwrap(), now);
    let (_small, tree) = store();
    put_parts(&tree, PATH, [gap(0)]);
    let small = start_heap(tree, 0, now);
    let rise = usize::try_from(large - small).unwrap();
    let (frame, unpacked) = lengths(largest());
    println!(
        "the start rose {rise} bytes over {small}, of a bound of {}",
        bound()
    );
    assert!(rise <= bound(), "{rise} of {}", bound());
    assert!(rise >= frame + unpacked, "{rise}");
}

/// A log that takes each append and writes nothing: the closes of a start seal on it.
struct Appends {
    tree: Tree,
    next: u32,
}

impl Log for Appends {
    fn append(&mut self, _: &Body<'_>) -> Result<Position, LogFault> {
        self.next += 1;
        Ok(Position {
            segment: 2,
            frame: self.next,
        })
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        Ok(())
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        None
    }
}

/// The most heap of a start of the rollups on segment 1 at `PATH` of `tree`, whose frame 1 holds
/// the hourly lists of the hour before `DAY`, and a month file of the seal of that hour. The seal
/// names those lists and covers that frame, and no daily lists of its day are written, so the day
/// owes them. The start counts the frames after it, and the close that the last of them makes
/// writes the daily lists. The months after the start.
fn owed_start_heap(tree: Tree, now: i64) -> (i64, Months) {
    let hour = DAY - HOUR_MS;
    let (year, month) = month_of(hour);
    let found = read_month(&tree, year, month).unwrap();
    let mut file = MonthFile::open(&tree, year, month, found.as_ref()).unwrap();
    let at = Position {
        segment: 1,
        frame: 1,
    };
    let seal = Seal {
        hour,
        hours: 1,
        counters: Counters::default(),
        devices: 1,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: Sampling::default(),
        origin: Some(hour),
        early_parts: 0,
        lists: Some(at),
        covers: Some(at),
        corrections: Vec::new(),
    };
    file.append(&Body::Seal(Box::new(seal))).unwrap();
    file.sync().unwrap();
    drop(file);
    assert!(!holds_daily(&Months::read(&tree).unwrap(), DAY - DAY_MS));
    let found = Found::read(&tree).unwrap();
    let segments = vec![Segment {
        number: 1,
        path: PATH.to_owned(),
    }];
    let mut log = Appends { tree, next: 0 };
    let (rollups, most) =
        most_of(|| Rollups::start(found, segments, now, OPEN_HOUR, 400, &mut log).unwrap());
    assert!(!rollups.replaying());
    (most, Months::read(&log.tree).unwrap())
}

/// Whether a month file of `months` holds the daily lists of the day that starts at `day`.
fn holds_daily(months: &Months, day: i64) -> bool {
    months
        .files
        .iter()
        .any(|file| file.daily.iter().any(|lists| lists.day == day))
}

/// The segment of a start whose close writes owed daily lists: the gap frame 0, the hourly lists
/// of the hour before `DAY` at frame 1, the frames of rows `frame` of the hour `DAY` to `mib`
/// MiB, and `later`, of rows two hours later, last.
fn owed_segment(tree: &Tree, frame: &[u8], later: &[u8], mib: usize) {
    let count = (mib * MIB / frame.len()).saturating_sub(1).max(1);
    let rows = (0..count).map(|n| renumbered(frame, n as u32 + 2, n as u64));
    let last = renumbered(later, count as u32 + 2, count as u64);
    let parts = [gap(0), lists_frame(1, DAY - HOUR_MS)]
        .into_iter()
        .chain(rows)
        .chain([last]);
    put_parts(tree, PATH, parts);
}

/// A start of the rollups that counts a segment of 64 MiB of the largest frames, whose last frame
/// makes a close that writes the daily lists that a day owes, from the hourly lists in that same
/// segment. The read of the start holds that frame and its body while the close reads the
/// segment again, so the start holds at least two frames and their bodies at once, and rises over
/// the same start on a segment of small frames by at most twice the bound of a read. Both write
/// the daily lists of the day. Break: the read of the hourly lists reads the file whole.
#[test]
fn a_start_whose_close_writes_owed_daily_lists_holds_two_reads_at_most() {
    let now = DAY + 3 * HOUR_MS;
    let (_large, tree) = store();
    owed_segment(&tree, largest(), largest_later(), 64);
    let (large, months) = owed_start_heap(tree, now);
    assert!(holds_daily(&months, DAY - DAY_MS));
    let (_small, tree) = store();
    let small_rows = renumbered(&rows_frame(3, 16, DAY), 1, 0);
    let small_later = renumbered(&rows_frame(4, 16, DAY + 2 * HOUR_MS), 1, 0);
    owed_segment(&tree, &small_rows, &small_later, 0);
    let (small, months) = owed_start_heap(tree, now);
    assert!(holds_daily(&months, DAY - DAY_MS));
    let rise = usize::try_from(large - small).unwrap();
    let (frame, unpacked) = lengths(largest());
    println!(
        "the start with owed lists held {large} bytes, a rise of {rise} over {small}, of twice \
         the bound {}",
        2 * bound()
    );
    assert!(rise <= 2 * bound(), "{rise} of {}", 2 * bound());
    // The peak of the large start alone: two frames and their bodies at once. The peak of the
    // small start comes from another step of the start, so the rise leaves part of it out.
    assert!(
        usize::try_from(large).unwrap() >= 2 * (frame + unpacked),
        "{large}"
    );
}

/// Write the segment at `path` of `tree` of the most that a read holds: the gap frame 0, two of
/// the largest frames whose CRC holds and whose body fails after its unpack, then the largest
/// valid frames to `mib` MiB. At the first of the two, the read holds that frame and its body,
/// and its look ahead holds the second as a candidate with its body, so the frame, the candidate
/// and both bodies are full at once. The frames that a read of it gives: the gap frame and the
/// valid frames after the run of damage.
pub(crate) fn the_largest_read(tree: &Tree, path: &str, mib: usize) -> usize {
    let frame = largest();
    let count = mib * MIB / frame.len() - 2;
    let parts = [
        gap(0),
        fails_late(&renumbered(frame, 1, 0)),
        fails_late(&renumbered(frame, 2, 1)),
    ]
    .into_iter()
    .chain((0..count).map(|n| renumbered(frame, n as u32 + 3, n as u64 + 2)));
    put_parts(tree, path, parts);
    count + 1
}

/// A small segment at `path` of `tree` whose read runs each path of the read of
/// [`the_largest_read`]: a frame of rows, a run of damage and its look ahead.
pub(crate) fn a_small_read(tree: &Tree, path: &str) {
    let rows = renumbered(&rows_frame(3, 16, DAY), 1, 0);
    put_parts(
        tree,
        path,
        [gap(0), fails_late(&rows), renumbered(&rows, 2, 1)],
    );
}

/// Two of the largest frames that fail after their unpack, then valid frames to 64 MiB: the
/// frame, the candidate and both bodies are full at once, within the bound. Both are one run of
/// damage, and the read is that of the model. Break: the look ahead reads the rest of the file
/// in one buffer.
#[test]
fn a_look_ahead_after_the_largest_frames_holds_two_of_each() {
    let (_root, tree) = store();
    let count = the_largest_read(&tree, PATH, 64);
    let (read, most) = most_of(|| {
        let mut count = 0;
        let checked = frames_read(&tree, PATH, &mut |_, _| {
            count += 1;
            ControlFlow::Continue(())
        });
        (checked.unwrap().unwrap(), count)
    });
    assert_eq!(read, (whole(1, false), count));
    let (len, unpacked) = lengths(largest());
    let most = usize::try_from(most).unwrap();
    println!(
        "the look ahead held {most} bytes, of a bound of {}",
        bound()
    );
    assert!(most <= bound(), "{most} of {}", bound());
    assert!(most >= 2 * (len + unpacked), "{most}");
}

/// Frames of rows at four sizes, each about 1.6 times the one before, whose CRC holds and whose
/// body fails after its unpack, each after a small damaged frame and before a valid one. Read
/// at each damaged frame, the look ahead takes the frame as a candidate; read at the frame
/// itself, the frame buffer takes it. After each step each buffer holds exactly the largest
/// length that it took. Break: grow by `reserve` and `resize`, as a plain vector does, which
/// doubles 1.6 times to 2.
#[test]
fn buffers_that_grow_through_larger_candidates_grow_exactly() {
    let (_root, tree) = store();
    let sized: Vec<Vec<u8>> = [230, 380, 620, 1_000]
        .iter()
        .enumerate()
        .map(|(n, path)| fails_late(&renumbered(&rows_frame(n as u64, *path, DAY), 1, 0)))
        .collect();
    let mut parts = Vec::new();
    for frame in &sized {
        parts.extend([bad_crc(gap(0)), frame.clone(), gap(5)]);
    }
    let places = put_parts(&tree, PATH, parts);
    let mut frames = Frames::open(&tree, PATH).unwrap().unwrap();
    let mut budget = Budget::of_len(frames.size());
    for (n, frame) in sized.iter().enumerate() {
        let (len, unpacked) = lengths(frame);
        let mut body = Vec::new();
        let damaged = places[3 * n];
        let state = frames.state(damaged, Before::default(), &mut body, &mut budget);
        assert!(matches!(state, Ok(State::Corrupt { .. })), "{state:?}");
        let [_, candidate, scratch, window] = frames.capacities();
        assert_eq!(
            (candidate, scratch, window),
            (len, unpacked, WINDOW_BYTES),
            "{n}"
        );
        let mut body = Vec::new();
        let state = frames.state(places[3 * n + 1], Before::default(), &mut body, &mut budget);
        assert!(matches!(state, Ok(State::Corrupt { .. })), "{state:?}");
        assert_eq!(body.capacity(), unpacked, "{n}");
        assert_eq!(frames.capacities()[0], len, "{n}");
    }
}

/// A frame torn at 8 MiB, its CRC failing at its full length, then 50 MiB of zeros: a torn tail,
/// within the bound. Break: read the zeros whole.
#[test]
fn a_torn_tail_before_many_zeros_holds_one_window() {
    let (_root, tree) = store();
    let frame = largest();
    let count = 8 * MIB / frame.len();
    let parts = std::iter::once(gap(0))
        .chain((0..count).map(|n| renumbered(frame, n as u32 + 1, n as u64)))
        .chain([bad_crc(gap(count as u32 + 1))])
        .chain((0..50).map(|_| vec![0; MIB]));
    put_parts(&tree, PATH, parts);
    let (checked, most) = most_of(|| bounded_checked(&tree));
    assert_eq!(checked, whole(0, true));
    let most = usize::try_from(most).unwrap();
    assert!(most <= bound(), "{most} of {}", bound());
}

fn bounded_checked(tree: &Tree) -> Checked {
    frames_read(tree, PATH, &mut |_, _| ControlFlow::Continue(()))
        .unwrap()
        .unwrap()
}

/// The read ends at the size of the file at its open: a frame that an append adds while it
/// reads is not read. Break: take the size of the file again at each frame.
#[test]
fn a_read_ends_at_the_size_at_its_open_while_the_file_grows() {
    use std::io::Write;
    let (_root, tree) = store();
    put_parts(&tree, PATH, [gap(0), gap(1)]);
    let mut frames = Frames::open(&tree, PATH).unwrap().unwrap();
    let mut seen = Vec::new();
    let checked = walk_frames(&mut frames, &mut |number, _| {
        if number == 0 {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(on_disk(&tree, PATH))
                .unwrap();
            file.write_all(&gap(2)).unwrap();
        }
        seen.push(number);
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!((seen, checked), (vec![0, 1], whole(0, false)));
    assert_eq!(bounded(&tree, PATH).0.len(), 3);
}

/// A segment that goes while it reads, through the account of its tree: the read gives the
/// frames of the model, and the account holds its blocks until the read drops, then frees them.
/// Break: drop the hold of the account at the open.
#[test]
fn a_segment_pruned_while_it_reads_stays_charged_to_the_end_of_the_read() {
    let (_root, tree) = store();
    let file = [gap(0), gap(1), gap(2)].concat();
    put(&tree, &file);
    let account = crate::retention::bind(
        &tree,
        crate::retention::Policy {
            limit: 64 << 20,
            target: 0,
            max_segments: 8,
        },
    )
    .unwrap();
    let mut frames = Frames::open(&tree, PATH).unwrap().unwrap();
    let mut seen = Vec::new();
    let checked = walk_frames(&mut frames, &mut |number, body| {
        if number == 0 {
            let out = tree.backups_out().unwrap().unwrap();
            tree.remove(&out, PATH).unwrap();
            assert!(!on_disk(&tree, PATH).exists());
        }
        seen.push((number, format!("{body:?}")));
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!((seen, checked), model(&file));
    let usage = account.usage();
    assert_eq!((usage.held, usage.segments), (1, 0));
    assert!(usage.bytes > 0);
    drop(frames);
    let usage = account.usage();
    assert_eq!((usage.held, usage.bytes), (0, 0));
}

/// Rows and counts of each hour of `hours` with the rollups off, so no seal covers them.
fn unseen_hours(bench: &mut Bench, hours: &[i64]) {
    for hour in hours {
        let rows = vec![
            row(0, hour + 10 * MINUTE, Some("a.example"), 1),
            row(0, hour + 20 * MINUTE, Some("b.example"), 2),
        ];
        bench.rows_unseen(rows, OneIn::EVERY);
        bench.counts_unseen(vec![CountGroup {
            hour: *hour,
            counters: Counters {
                queries: 3,
                ..Counters::default()
            },
        }]);
    }
}

fn seals(root: &Path) -> Vec<Seal> {
    let tree = Tree::make(root, "telemetry", free()).unwrap();
    Months::read(&tree)
        .unwrap()
        .seals()
        .into_iter()
        .cloned()
        .collect()
}

/// The path on the disk of the last segment of the store at `root`, and the place of its last
/// valid frame.
fn last_frame(root: &Path) -> (PathBuf, usize) {
    let telemetry = root.join("telemetry");
    let path = telemetry.join(segment_paths(&telemetry).last().unwrap());
    let file = std::fs::read(&path).unwrap();
    let last = whole_steps(&file)
        .iter()
        .filter(|(_, seen)| matches!(seen, Seen::Valid(..)))
        .map(|(at, _)| *at)
        .next_back()
        .unwrap();
    (path, last)
}

/// A store of a seal, then four hours with the rollups off in one segment, so a start counts
/// their frames and closes the hours before each frame of a later hour. The hour of the seal.
fn four_unseen_hours(root: &Path) -> i64 {
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root, open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    drop(bench);
    let (mut off, _) = Bench::start(root, open + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    let hours: Vec<i64> = (1..5).map(|n| open + n * HOUR_MS).collect();
    unseen_hours(&mut off, &hours);
    drop(off);
    open
}

/// A start counts the frames of hours H to H+3 again. The frames of H+2 close H, so its seal is
/// on the disk, and then the read of the last frame of the segment fails: the rollups stop with
/// the read error, and the seal of H stays. A start after it counts each question once. Breaks:
/// end a read that fails as whole, and write the seal of H with no position that it covers.
#[test]
fn a_read_error_after_a_seal_inside_a_segment_turns_the_rollups_off_and_a_restart_counts_once() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = four_unseen_hours(root.path());
    let h = open + HOUR_MS;
    let now = open + 5 * HOUR_MS + MINUTE;
    let (path, last) = last_frame(root.path());
    let fails = read_hooks::fail_reads_past(path, last);
    let started = Bench::try_start(root.path(), now, OPEN_HOUR, 400);
    drop(fails);
    match started {
        Err(StartError::Read(error)) => {
            assert!(
                error.to_string().contains("a read that a test fails"),
                "{error}"
            );
        }
        Err(error) => panic!("{error}"),
        Ok((_, closed)) => panic!("the start read past the fault: {closed:?}"),
    }
    assert!(
        seals(root.path()).iter().any(|seal| seal.hour == h),
        "{:#?}",
        seals(root.path())
    );
    let (mut bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    assert_eq!(bench.flush(now + HOUR_MS), Closed::Done);
    let (logged, sealed) = (in_the_log(root.path()), in_the_seals(root.path()));
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// A start whose close before a frame of a later hour finds no room: the close waits, and a
/// read of a later frame of the segment would fail. The start says that it waits, as the read
/// ends at the close that waits, and the next close counts the rest once. Break: go on with the
/// read past the close that waits, and take its error before the close.
#[test]
fn a_read_error_after_a_close_waits_keeps_the_wait() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = four_unseen_hours(root.path());
    let month = {
        let (year, month) = month_of(open);
        format!("telemetry/{}", month_path(year, month))
    };
    recorder.fail(Step::Write, &month, Errno::NOSPC);
    recorder.fail(Step::Write, &month, Errno::NOSPC);
    let now = open + 5 * HOUR_MS + MINUTE;
    let (path, last) = last_frame(root.path());
    let fails = read_hooks::fail_reads_past(path, last);
    let started = Bench::try_start(root.path(), now, OPEN_HOUR, 400);
    drop(fails);
    let (mut bench, closed) = started.unwrap();
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.replaying() && bench.rollups.waits());
    assert_eq!(bench.close(now), Closed::Done);
    assert!(!bench.rollups.replaying());
    assert_eq!(bench.flush(now + HOUR_MS), Closed::Done);
    let (logged, sealed) = (in_the_log(root.path()), in_the_seals(root.path()));
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// The frame of the hourly lists of `hour`, numbered `number`.
fn lists_frame(number: u32, hour: i64) -> Vec<u8> {
    let list = List {
        entries: vec![Entry {
            key: "a.example",
            count: 1,
            blocked: 0,
        }],
        other: 0,
        whole: true,
    };
    let lists = HourlyLists {
        hour,
        lists: TopLists {
            names: list.clone(),
            clients: list.clone(),
            blocked: List {
                entries: Vec::new(),
                other: 0,
                whole: true,
            },
        },
    };
    frame::write(number, &Body::HourlyLists(Box::new(lists))).unwrap()
}

/// Two segments of two hourly lists each. A read of the first that fails after its first list
/// leaves both lists of that segment missing where the read is tolerant, and keeps those of the
/// second; with no fault each list is there. Break: keep the lists found before the error.
#[test]
fn a_segment_whose_read_fails_midway_leaves_all_its_lists_missing() {
    let (_root, tree) = store();
    let (h1, h2) = (DAY, DAY + HOUR_MS);
    let paths = ["log/2026/12/12/001.seg", "log/2026/12/12/002.seg"];
    let mut second = 0;
    for path in paths {
        let places = put_parts(
            &tree,
            path,
            [lists_frame(0, h1), gap(1), lists_frame(2, h2)],
        );
        second = places[2];
    }
    let segments: Vec<Segment> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| Segment {
            number: n as u64 + 1,
            path: (*path).to_owned(),
        })
        .collect();
    let at = |segment, frame| Position { segment, frame };
    let wanted = [
        (at(1, 0), h1),
        (at(1, 2), h2),
        (at(2, 0), h1),
        (at(2, 2), h2),
    ];
    let found = |lists: &std::collections::BTreeMap<Position, OwnedLists>| {
        lists.keys().copied().collect::<Vec<_>>()
    };
    let all = hourly_lists(&tree, &segments, &wanted, true).unwrap();
    assert_eq!(found(&all), wanted.map(|(at, _)| at));
    let fails = read_hooks::fail_reads_past(on_disk(&tree, paths[0]), second);
    let some = hourly_lists(&tree, &segments, &wanted, true).unwrap();
    assert!(hourly_lists(&tree, &segments, &wanted, false).is_err());
    drop(fails);
    assert_eq!(found(&some), [at(2, 0), at(2, 2)]);
}
