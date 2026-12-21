//! The damage of a run in its health: the sink of the run takes what its starts and its reads
//! find, each piece of evidence once, and each set aside. The metric counts each frame that an
//! index names and that does not read, once in a run. A file written again at its path is no
//! damage, and neither is a cut.
//!
//! A read runs on a thread of the reads, so the tests of the metric run their reads in a job of
//! their own, with a recorder of the test on that thread.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};

use super::testing::{HOUR, NOW, Run, STATS_DAYS, free, put_seal, send, step_shown, taken, until};
use crate::Filter;
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::durable::Tree;
use crate::frame::{self, Before, Body, HEADER_BYTES, Kind, Read};
use crate::index::INDEX_CACHE;
use crate::reads::testing::{Chunk, Snapshots, TestLog, catalog_of, row};
use crate::reads::{Ask, Barrier, Published, Reads, View};
use crate::retention::Policy;
use crate::segment::{
    self, Damage, Damaged, Evidence, OpenSegment, Place, Rule, SET_ASIDE, segment_bytes,
};
use crate::telemetry::DAMAGED_FRAMES;

/// The store of the runs of the tests.
const STORE: [u8; 16] = [7; 16];

/// The day before the day of [`NOW`], 2026-12-02 00:00 UTC.
const DAY_BEFORE: i64 = 1_796_256_000_000 - 24 * HOUR;

/// 2026-12-03 00:00 UTC, the day of the logs of the tests of the reads.
const DAY: i64 = crate::reads::testing::DAY;

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// The path of the month file of the clock of the runs.
const MONTH: &str = "rollups/2026-12.rollup";

/// The place and the length of each frame of rows of the segment file `bytes`, in its order.
fn rows_frames(bytes: &[u8]) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(Read::Valid { header, .. }) =
        frame::read(bytes, at, Before::default(), &mut unpacked)
    {
        if header.kind == Kind::Rows {
            found.push((at as u64, header.frame_len() as u64));
        }
        at += header.frame_len();
    }
    found
}

/// Flip 4 bytes of the body of the frame at `at` of the file `path`, in place.
fn damage_body(path: &Path, at: u64) {
    let mut bytes = std::fs::read(path).unwrap();
    let from = at as usize + HEADER_BYTES + 2;
    for byte in &mut bytes[from..from + 4] {
        *byte ^= 0x5a;
    }
    std::fs::write(path, bytes).unwrap();
}

/// A recorder of the test, and what it counts of [`DAMAGED_FRAMES`].
fn recorder() -> Arc<PrometheusRecorder> {
    Arc::new(PrometheusBuilder::new().build_recorder())
}

fn counted(recorder: &PrometheusRecorder) -> u64 {
    recorder
        .handle()
        .render()
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{DAMAGED_FRAMES} ")))
        .map_or(0, |value| value.trim().parse().unwrap())
}

/// A page of every row of `reads`, newest first, read in a job of the test whose metrics go to
/// `recorder`.
fn read_counted(
    reads: &Arc<Reads>,
    snapshots: &Snapshots,
    recorder: &Arc<PrometheusRecorder>,
) -> Page {
    let (held, snapshots, recorder) = (
        Arc::clone(reads),
        Arc::clone(snapshots),
        Arc::clone(recorder),
    );
    let answer = reads
        .run(move |slot| {
            metrics::with_local_recorder(&*recorder, || {
                let take = || Arc::clone(&snapshots.lock().unwrap());
                let view: &View<'_, Arc<Chunk>> = &|chunk: &Arc<Chunk>| chunk.rows.clone();
                let filter = Filter::default();
                let ask = Ask {
                    from: i64::MIN,
                    to: i64::MAX,
                    order: NEWEST,
                    cursor: Cursor::Newest,
                    limit: 1000,
                    filter: &filter,
                };
                held.page(slot, &take, view, &ask)
            })
        })
        .unwrap();
    answer
        .recv_timeout(super::testing::PATIENCE)
        .expect("the read answers within its patience")
        .unwrap()
}

/// Times a second apart from `at`.
fn seconds(at: i64, count: usize) -> Vec<i64> {
    (0..count as i64).map(|n| at + n * 1_000).collect()
}

/// A log of the tests with segment 1 sealed with three frames of ten rows, and segment 2 open
/// with one. The path of the file of segment 1, and the place of each of its frames of rows.
fn two_segments() -> (TestLog, std::path::PathBuf, Vec<(u64, u64)>) {
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    for frame in 0..3 {
        log.wait(&seconds(DAY + frame * 20_000, 10), &[1]);
        log.flush();
    }
    log.open_at(DAY + 100_000);
    log.wait(&seconds(DAY + 100_000, 10), &[1]);
    log.flush();
    let (_, place) = log.sealed[0];
    let path = log.tree.path().join(place.path());
    let frames = rows_frames(&std::fs::read(&path).unwrap());
    assert_eq!(frames.len(), 3);
    (log, path, frames)
}

/// The frame of a damage of `path` at `at`, that lost `rows` rows.
fn frame_at(path: &str, at: u64, rows: u64) -> Damage {
    Damage {
        path: path.to_owned(),
        evidence: Evidence::Frame { at },
        rows: Some(rows),
    }
}

/// A frame that does not read, read by two pages, is listed once, with its segment, its place
/// and its rows, and counts once. A second frame that does not read lists and counts too. A head
/// of a later version counts its rows as unreadable, and lists and counts nothing. Break:
/// `Walk::decode` records nothing.
#[test]
fn a_frame_that_does_not_read_is_listed_and_counted_once_and_a_later_head_is_no_damage() {
    let (log, path, frames) = two_segments();
    let place = log.sealed[0].1.path();
    damage_body(&path, frames[1].0);
    let recorder = recorder();
    for _ in 0..2 {
        let page = read_counted(&log.reads, &log.snapshots, &recorder);
        assert_eq!(page.unreadable, 10);
    }
    assert_eq!(
        log.reads.damaged().listed(),
        [frame_at(&place, frames[1].0, 10)]
    );
    assert_eq!(counted(&recorder), 1);
    damage_body(&path, frames[2].0);
    let page = read_counted(&log.reads, &log.snapshots, &recorder);
    assert_eq!(page.unreadable, 20);
    assert_eq!(
        log.reads.damaged().listed(),
        [
            frame_at(&place, frames[1].0, 10),
            frame_at(&place, frames[2].0, 10)
        ]
    );
    assert_eq!(counted(&recorder), 2);
    // The head of segment 1 becomes a frame of a later version, in the same file.
    let later = later_frame();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, &later, 0).unwrap();
    drop(file);
    let page = read_counted(&log.reads, &log.snapshots, &recorder);
    assert_eq!(page.unreadable, 30);
    assert_eq!(log.reads.damaged().listed().len(), 2);
    assert_eq!(counted(&recorder), 2);
}

/// A frame of a later version, version 2, with its CRC written again: no head that this build
/// reads.
fn later_frame() -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: DAY,
        to_at: DAY + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(0, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// The metric counts each frame that does not read once in a run, after many reads of it. No
/// other kind of evidence counts. A new run, with a sink of its own, counts again what its reads
/// find. Break: `Damaged::record` touches no counter.
#[test]
fn the_metric_counts_each_frame_once_in_a_run_and_a_new_run_counts_again() {
    let (log, path, frames) = two_segments();
    damage_body(&path, frames[0].0);
    let recorder = recorder();
    for _ in 0..5 {
        read_counted(&log.reads, &log.snapshots, &recorder);
    }
    assert_eq!(counted(&recorder), 1);
    let sink = log.reads.damaged();
    metrics::with_local_recorder(&*recorder, || {
        let place = log.sealed[0].1.path();
        sink.record(&place, Some(1), Evidence::Bytes { from: 1, to: 2 }, None);
        sink.record(&place, Some(1), Evidence::Trailer { footer: 9 }, None);
        sink.record(&place, Some(9), Evidence::Footer, None);
        sink.record(MONTH, None, Evidence::MonthFrame { from: 0, to: 5 }, None);
    });
    assert_eq!(sink.listed().len(), 5);
    assert_eq!(counted(&recorder), 1);
    // A restart: new reads of the same log, with a sink of their own.
    let again = Arc::new(Reads::behind_into(
        Arc::clone(&log.tree),
        catalog_of(&log.tree),
        INDEX_CACHE,
        Barrier::unbound(),
        Arc::new(Damaged::new()),
    ));
    for _ in 0..3 {
        read_counted(&again, &log.snapshots, &recorder);
    }
    assert_eq!(again.damaged().listed().len(), 1);
    assert_eq!(counted(&recorder), 2);
}

/// (b) A read caches the index of segment 1. The test then writes a new file at its path, a new
/// inode with its frames at other places: one place of the index falls in the body of a frame,
/// and one past the end. The reads count the rows as unreadable, and record nothing. (c) The
/// control: the same file, damaged in the body of a frame in place, is recorded. Break: the walk
/// records a frame whose file is not the one of its index.
#[test]
fn a_file_written_again_at_its_path_is_no_damage_and_a_damaged_body_is() {
    // (b)
    let (log, path, frames) = two_segments();
    let recorder = recorder();
    read_counted(&log.reads, &log.snapshots, &recorder);
    let old = std::fs::read(&path).unwrap();
    // The head as it was, then 7 bytes, then the first two frames of rows: the place of the
    // second falls in the body of the first, and the place of the third past the end.
    let (first, third) = (frames[0].0 as usize, frames[2].0 as usize);
    let mut new = old[..first].to_vec();
    new.extend(junk(7, 9));
    new.extend(&old[first..third]);
    assert!(new.len() < third + frames[2].1 as usize);
    let written = path.with_extension("again");
    std::fs::write(&written, &new).unwrap();
    std::fs::rename(&written, &path).unwrap();
    let page = read_counted(&log.reads, &log.snapshots, &recorder);
    assert!(page.unreadable >= 20, "{}", page.unreadable);
    assert_eq!(log.reads.damaged().listed(), []);
    assert_eq!(counted(&recorder), 0);
    // (c)
    let (log, path, frames) = two_segments();
    let recorder = self::recorder();
    read_counted(&log.reads, &log.snapshots, &recorder);
    damage_body(&path, frames[1].0);
    read_counted(&log.reads, &log.snapshots, &recorder);
    let place = log.sealed[0].1.path();
    assert_eq!(
        log.reads.damaged().listed(),
        [frame_at(&place, frames[1].0, 10)]
    );
    assert_eq!(counted(&recorder), 1);
}

/// The head of sealed segment 1 stops reading before any read loads its index: each read counts
/// its 30 rows as unreadable, and the sink lists a `Frame` at 0 with those rows once, which counts
/// once. Break: the load of an index records no head.
#[test]
fn a_head_that_does_not_read_at_the_load_of_its_index_is_listed_once() {
    let (log, path, _) = two_segments();
    let place = log.sealed[0].1.path();
    damage_body(&path, 0);
    let recorder = recorder();
    for _ in 0..2 {
        let page = read_counted(&log.reads, &log.snapshots, &recorder);
        assert_eq!(page.unreadable, 30);
    }
    assert_eq!(log.reads.damaged().listed(), [frame_at(&place, 0, 30)]);
    assert_eq!(counted(&recorder), 1);
}

/// (a) A read caches the index of segment 1, and its head then stops reading in the same file:
/// the next reads list a `Frame` at 0 once, which counts once. (b) A read caches the index, and a
/// new file with no head that reads takes the path: no damage. (c) A file shorter than the least
/// head takes the path of a segment whose index no read loaded: a cut, no damage. Breaks: a read
/// of a cached index records no head; it records a head of another file; it records a cut.
#[test]
fn a_head_that_stops_reading_under_a_cached_index_is_damage_only_in_its_file() {
    // (a)
    let (log, path, _) = two_segments();
    let place = log.sealed[0].1.path();
    let recorder = recorder();
    read_counted(&log.reads, &log.snapshots, &recorder);
    damage_body(&path, 0);
    for _ in 0..2 {
        let page = read_counted(&log.reads, &log.snapshots, &recorder);
        assert_eq!(page.unreadable, 30);
    }
    let listed = log.reads.damaged().listed();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(
        (listed[0].path.as_str(), listed[0].evidence),
        (place.as_str(), Evidence::Frame { at: 0 })
    );
    assert_eq!(counted(&recorder), 1);
    // (b)
    let (log, path, _) = two_segments();
    let recorder = self::recorder();
    read_counted(&log.reads, &log.snapshots, &recorder);
    let mut bytes = std::fs::read(&path).unwrap();
    for byte in &mut bytes[HEADER_BYTES + 2..HEADER_BYTES + 6] {
        *byte ^= 0x5a;
    }
    let written = path.with_extension("again");
    std::fs::write(&written, &bytes).unwrap();
    std::fs::rename(&written, &path).unwrap();
    let page = read_counted(&log.reads, &log.snapshots, &recorder);
    assert_eq!(page.unreadable, 30);
    assert_eq!(log.reads.damaged().listed(), []);
    assert_eq!(counted(&recorder), 0);
    // (c)
    let (log, path, _) = two_segments();
    let recorder = self::recorder();
    let head = std::fs::read(&path).unwrap();
    let short = crate::segment::min_head_len() - 1;
    std::fs::write(&path, &head[..short]).unwrap();
    let page = read_counted(&log.reads, &log.snapshots, &recorder);
    assert_eq!(page.unreadable, 30);
    assert_eq!(log.reads.damaged().listed(), []);
    assert_eq!(counted(&recorder), 0);
}

/// A run on a whole log: the health lists no damage and no set aside, and its reads touch no
/// counter. Break: `health_of` gives `damaged_more` with a count of 0.
#[test]
fn a_whole_log_lists_no_damage_and_counts_nothing() {
    let run = Run::started();
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: NEWEST,
        cursor: Cursor::Newest,
        limit: 1000,
        filter: &filter,
    };
    run.flow().page(&ask).unwrap();
    let health = run.flow().health();
    assert_eq!(health.damaged, []);
    assert_eq!(health.damaged_more, None);
    assert_eq!(health.set_aside, []);
    let (log, _, _) = two_segments();
    let recorder = recorder();
    read_counted(&log.reads, &log.snapshots, &recorder);
    assert_eq!(counted(&recorder), 0);
    assert_eq!(log.reads.damaged().listed(), []);
}

/// A segment `number` of the store of the runs, the `slot`th of the day of `at`, with one frame
/// of rows for each count of `frames` from the id `first`. The path of its file and the place of
/// each of its frames of rows.
fn segment_of(
    tree: &Tree,
    (at, slot, number): (i64, u32, u64),
    first: u64,
    frames: &[u64],
) -> (OpenSegment, String) {
    let place = Place::of_day(at, slot).unwrap();
    let mut open = OpenSegment::open(tree, place, number, STORE, at, segment_bytes(1024)).unwrap();
    let mut id = first;
    for (n, count) in frames.iter().enumerate() {
        let rows = (0..*count)
            .map(|k| row(id + k, at + n as i64 * 10_000 + k as i64, 1))
            .collect();
        open.append(&Body::Rows(rows)).unwrap();
        id += count;
    }
    open.sync().unwrap();
    (open, place.path())
}

/// The bytes of the file `path` of the store of `run`.
fn file_of(run: &Run, path: &str) -> Vec<u8> {
    std::fs::read(run.telemetry().join(path)).unwrap()
}

/// Write `bytes` as the file `path` of `tree`, with its folders.
fn put(tree: &Tree, path: &str, bytes: &[u8]) {
    if let Some((folder, _)) = path.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let file = tree.create(path).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync_data().unwrap();
}

/// Bytes of a seeded generator: no frame starts in them.
fn junk(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Read pages of `run` until its health lists `count` entries of damage: the catalog of the
/// reads holds the sealed segments once the writer feeds it.
fn listed(run: &Run, count: usize) -> Vec<Damage> {
    let began = std::time::Instant::now();
    loop {
        page_of(run);
        let damaged = run.flow().health().damaged;
        if damaged.len() >= count {
            return damaged;
        }
        assert!(
            began.elapsed() < super::testing::PATIENCE,
            "the damage in the health: {damaged:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A page of every row of the run, newest first.
fn page_of(run: &Run) {
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: NEWEST,
        cursor: Cursor::Newest,
        limit: 1000,
        filter: &filter,
    };
    until("a page of the run", || run.flow().page(&ask).is_ok());
}

/// A page of every row of the sealed segments of `run`, by reads behind the barrier of its flow,
/// which record into the sink of the run. The test builds their catalog from the segments on the
/// disk, so a page of them reads each sealed segment, and its sink is that of the run.
fn sealed_page(run: &Run) -> Page {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let catalog = catalog_of(&tree);
    let reads = Arc::new(run.flow().reads(Arc::new(tree), catalog));
    let held = Arc::clone(&reads);
    let answer = reads
        .run(move |slot| {
            let published = Arc::new(Published::<()> {
                open: None,
                frames: Vec::new(),
                names: None,
                synced: Some(1 << 62),
                chunks: Vec::new(),
                issued: 1 << 62,
            });
            let take = || Arc::clone(&published);
            let view: &View<'_, ()> = &|_: &()| Vec::new();
            let filter = Filter::default();
            let ask = Ask {
                from: i64::MIN,
                to: i64::MAX,
                order: NEWEST,
                cursor: Cursor::Newest,
                limit: 1000,
                filter: &filter,
            };
            held.page(slot, &take, view, &ask)
        })
        .unwrap();
    answer
        .recv_timeout(super::testing::PATIENCE)
        .expect("the read answers within its patience")
        .unwrap()
}

/// One run with each kind of evidence and one set aside: a frame of rows that does not read, a
/// trailer that does not read behind a footer that reads, a footer that an earlier start marked,
/// damaged bytes between valid frames in the newest segment, a seal of the month file of the
/// clock that does not read, and a segment with no valid frame. A read of the sealed segments by
/// the reads of the flow finds the frame of rows. The health lists each kind with its path and its
/// place, and lists the set aside. Then a run with the cuts alone: a segment shorter than a head,
/// a segment with a prefix of a head, and a month file of the clock torn at its start. The two
/// short segments go as empty files go, the month file is written again with no set aside, and
/// the health lists none of them. Break: `no_valid_frame` sets aside a cut.
#[test]
fn the_health_lists_each_kind_of_damage_and_the_set_aside_and_no_cut() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    // A segment whose footer an earlier start marked: damaged bytes kept in a segment that is
    // not the newest, sealed again.
    let (marked, marked_path) = segment_of(&tree, (DAY_BEFORE, 1, 1), 1, &[4, 4, 4, 4, 4]);
    let hit = rows_frames(&file_of(&run, &marked_path))[1];
    drop(marked);
    damage_body(&run.telemetry().join(&marked_path), hit.0);
    let (newer, _) = segment_of(&tree, (DAY_BEFORE, 2, 2), 21, &[2]);
    newer.seal(Rule::Size).unwrap();
    let earlier = segment::Start {
        store: STORE,
        now: DAY_BEFORE + 2 * HOUR,
        covered: None,
        size_bound: segment_bytes(1024),
        bound: crate::frame::HeadBound::Unknown,
    };
    let log = segment::start_into(&tree, &earlier, &Damaged::new()).unwrap();
    let (slot, number) = (log.open.place().number + 1, log.open.number() + 1);
    log.open.seal(Rule::Size).unwrap();
    // A sealed segment with a frame of rows that a read finds damaged.
    let at = (DAY_BEFORE + 3 * HOUR, slot, number);
    let (open, frame_path) = segment_of(&tree, at, 30, &[3, 3, 3]);
    open.seal(Rule::Size).unwrap();
    let frame_hit = rows_frames(&file_of(&run, &frame_path))[1].0;
    damage_body(&run.telemetry().join(&frame_path), frame_hit);
    // A sealed segment whose trailer does not read behind a footer that reads.
    let at = (DAY_BEFORE + 4 * HOUR, slot + 1, number + 1);
    let (open, trailer_path) = segment_of(&tree, at, 40, &[3, 3]);
    let sealed = open.seal(Rule::Size).unwrap();
    let bytes = file_of(&run, &trailer_path);
    let last = sealed.entries.last().unwrap();
    let footer = (bytes.len() - frame::FOOTER_BYTES) as u64;
    let part = last.offset + u64::from(last.length);
    let full = run.telemetry().join(&trailer_path);
    let mut damaged = bytes.clone();
    damaged[part as usize + HEADER_BYTES + 4] ^= 0x5a;
    std::fs::write(&full, &damaged).unwrap();
    // The newest segment, with damaged bytes between valid frames.
    let (open, bytes_path) = segment_of(&tree, (NOW - HOUR, 1, number + 2), 50, &[2, 2, 2, 2, 2]);
    drop(open);
    let frames = rows_frames(&file_of(&run, &bytes_path));
    damage_body(&run.telemetry().join(&bytes_path), frames[1].0);
    // A segment with no valid frame.
    let junk_path = "log/2026/12/01/001.seg";
    put(&tree, junk_path, &junk(4096, 3));
    // The month file of the clock, with three seals of a day before the rows, the second damaged.
    let mut ends = Vec::new();
    for hour in 0..3 {
        put_seal(&tree, DAY_BEFORE - 24 * HOUR + hour * HOUR, None);
        ends.push(file_of(&run, MONTH).len() as u64);
    }
    damage_body(&run.telemetry().join(MONTH), ends[0]);
    drop(tree);
    run.start(free());
    run.until_started();
    page_of(&run);
    // The frame of rows is found by a read of its sealed segment.
    assert_eq!(sealed_page(&run).unreadable, 3);
    let mut damage = listed(&run, 5);
    damage.sort_by(|one, two| one.path.cmp(&two.path));
    let evidence: Vec<(&str, Evidence)> = damage
        .iter()
        .map(|damage| (damage.path.as_str(), damage.evidence))
        .collect();
    assert_eq!(
        evidence,
        [
            (marked_path.as_str(), Evidence::Footer),
            (frame_path.as_str(), Evidence::Frame { at: frame_hit }),
            (trailer_path.as_str(), Evidence::Trailer { footer }),
            (
                bytes_path.as_str(),
                Evidence::Bytes {
                    from: frames[1].0,
                    to: frames[2].0
                }
            ),
            (
                MONTH,
                Evidence::MonthFrame {
                    from: ends[0],
                    to: ends[1]
                }
            ),
        ]
    );
    let health = run.flow().health();
    assert_eq!(health.damaged_more, None);
    assert_eq!(health.set_aside.len(), 1, "{:?}", health.set_aside);
    let aside = &health.set_aside[0];
    assert_eq!(aside.path, junk_path);
    assert!(aside.moved(), "{aside:?}");
    assert!(!run.telemetry().join(junk_path).exists());
    assert!(run.stop());

    // The cuts alone.
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let head = frame::write(
        0,
        &Body::Head(frame::Head {
            store: STORE,
            segment: 1,
            opened_at: DAY_BEFORE,
            bound: frame::HeadBound::Unknown,
        }),
    )
    .unwrap();
    let short = "log/2026/12/02/001.seg";
    let prefix = "log/2026/12/02/002.seg";
    put(&tree, short, &junk(10, 4));
    put(&tree, prefix, &head[..head.len() - 3]);
    put_seal(&tree, DAY_BEFORE - 24 * HOUR, None);
    let month = file_of(&run, MONTH);
    let full = run.telemetry().join(MONTH);
    std::fs::write(&full, &month[..month.len() - 3]).unwrap();
    drop(tree);
    run.start(free());
    run.until_started();
    page_of(&run);
    let health = run.flow().health();
    assert_eq!(health.damaged, []);
    assert_eq!(health.set_aside, []);
    assert!(!run.telemetry().join(short).exists());
    assert!(!run.telemetry().join(prefix).exists());
    let aside = std::fs::read_dir(run.telemetry().join(SET_ASIDE)).map_or(0, Iterator::count);
    assert_eq!(aside, 0);
}

/// A run on whole month files. The test damages a seal of the month file of the clock, and the
/// writer then appends the next seal, so the catalog of the stats reads the file again at its
/// next refresh: the health lists the month file and the place of the frame. Break: the catalog
/// records nothing.
#[test]
fn a_month_file_that_a_refresh_reads_again_lists_its_damaged_frame() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut ends = Vec::new();
    for hour in 0..3 {
        put_seal(&tree, DAY_BEFORE + hour * HOUR, None);
        ends.push(file_of(&run, MONTH).len() as u64);
    }
    drop(tree);
    run.start(free());
    run.until_started();
    let stats = run.flow().stats(
        Tree::make(run.root.path(), "telemetry", free()).unwrap(),
        STATS_DAYS,
    );
    until("a read of the stats", || {
        stats.hourly(DAY_BEFORE, NOW, NOW).is_ok()
    });
    assert_eq!(run.flow().health().damaged, []);
    damage_body(&run.telemetry().join(MONTH), ends[0]);
    let before = file_of(&run, MONTH).len();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2);
    step_shown(&run, Duration::from_secs(3_600));
    run.flush_until("the next seal", |_| file_of(&run, MONTH).len() > before);
    let later = NOW + 2 * HOUR;
    until("a read of the stats", || {
        stats.hourly(DAY_BEFORE, later, later).is_ok()
    });
    let damage = run.flow().health().damaged;
    assert_eq!(
        damage,
        [Damage {
            path: MONTH.to_owned(),
            evidence: Evidence::MonthFrame {
                from: ends[0],
                to: ends[1]
            },
            rows: None,
        }]
    );
}

/// A start sets aside a segment and seals a trailer again, then finds no room for the next
/// segment, as the account holds the most segments. The writer waits for room, and once the
/// account has room it starts again and runs. The health lists the set aside once and the
/// trailer once. Break: the start of the flow takes a sink of its own.
#[test]
fn a_start_that_tries_again_lists_its_damage_once() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let (open, _) = segment_of(&tree, (DAY_BEFORE, 1, 1), 1, &[3]);
    open.seal(Rule::Size).unwrap();
    let (open, trailer_path) = segment_of(&tree, (DAY_BEFORE, 2, 2), 10, &[3, 3]);
    let sealed = open.seal(Rule::Size).unwrap();
    let last = sealed.entries.last().unwrap();
    let part = last.offset + u64::from(last.length);
    let full = run.telemetry().join(&trailer_path);
    let mut bytes = std::fs::read(&full).unwrap();
    let footer = (bytes.len() - frame::FOOTER_BYTES) as u64;
    bytes[part as usize + HEADER_BYTES + 4] ^= 0x5a;
    std::fs::write(&full, &bytes).unwrap();
    let junk_path = "log/2026/12/01/001.seg";
    put(&tree, junk_path, &junk(4096, 5));
    drop(tree);
    run.policy = Some(Policy {
        limit: 1 << 40,
        target: 1 << 39,
        max_segments: 2,
    });
    run.start(free());
    for _ in 0..100 {
        if run.flow().health().full {
            break;
        }
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(20));
    }
    let health = run.flow().health();
    assert!(health.starting && health.full, "{health:?}");
    run.account.as_ref().unwrap().set_policy(Policy {
        limit: 1 << 40,
        target: 1 << 39,
        max_segments: 64,
    });
    run.step_until("the start", Duration::from_secs(600), |flow| {
        !flow.health().starting
    });
    let health = run.flow().health();
    assert_eq!(
        health.damaged,
        [Damage {
            path: trailer_path,
            evidence: Evidence::Trailer { footer },
            rows: None,
        }]
    );
    assert_eq!(health.set_aside.len(), 1, "{:?}", health.set_aside);
    assert_eq!(health.set_aside[0].path, junk_path);
    assert!(health.set_aside[0].moved());
}

/// The end of a half move with the account bound: a segment with no valid frame has a second
/// name in `set-aside/`, as after a cut between the link and the unlink, and the account of the
/// run charges both names at its bind. The start ends the move: the file is gone from `log/`,
/// `set-aside/` holds its one name with no `.2`, and the account charges that name once, as after
/// a rename. Break: the end of the move in the account links the new name in place of a rename.
#[test]
fn the_start_ends_a_half_move_and_the_account_charges_the_file_once() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let path = "log/2026/12/01/001.seg";
    put(&tree, path, &junk(64 << 10, 6));
    let stamp = segment::stamp(NOW);
    let name = format!("{SET_ASIDE}/{}.damaged-{stamp}", path.replace('/', "-"));
    tree.make_folders(SET_ASIDE).unwrap();
    drop(tree);
    let telemetry = run.telemetry();
    std::fs::hard_link(telemetry.join(path), telemetry.join(&name)).unwrap();
    run.start(free());
    run.until_started();
    assert!(!telemetry.join(path).exists());
    let names: Vec<String> = std::fs::read_dir(telemetry.join(SET_ASIDE))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [name.trim_start_matches("set-aside/")]);
    let health = run.flow().health();
    assert_eq!(health.set_aside.len(), 1);
    assert_eq!(health.set_aside[0].to.as_deref(), Some(name.as_str()));
    let account = run.account.as_ref().unwrap();
    let generation = account.generation(&name).expect("the name in the account");
    let stat = std::fs::metadata(telemetry.join(&name)).unwrap();
    assert_eq!(
        account.identity(generation),
        Some((
            std::os::unix::fs::MetadataExt::dev(&stat),
            std::os::unix::fs::MetadataExt::ino(&stat)
        ))
    );
    // A link in the account would keep the entry of the old name.
    assert_eq!(account.generation(path), None);
    // The account holds the one name of the file, and the files of `log/` that the start made.
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let log = crate::segment::stat_files(&tree, crate::retention::LOG).unwrap();
    let blocks = |stat: &rustix::fs::Stat| crate::retention::blocks(stat);
    let aside = blocks(&rustix::fs::stat(telemetry.join(&name)).unwrap());
    let usage = account.usage();
    assert_eq!(
        usage.bytes,
        aside + log.iter().map(|(_, stat)| blocks(stat)).sum::<u64>(),
        "{usage:?} {log:?}"
    );
    assert_eq!(usage.segments, log.len() as u64, "{usage:?}");
}
