//! Two bounds of the memory of the store that only the counter of the heap of one thread can
//! measure: what a start of the rollups keeps of the seals and of the days that owe their daily
//! lists, and the heap of a page at the most segments that its copy of the catalog can hold. The
//! helpers that set them up also serve the child of the peak, in `peak_tests`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

use crate::bands::BANDS;
use crate::cursor::{Cursor, Direction, Order, Page, Sort};
use crate::durable::Tree;
use crate::filter::Filter;
use crate::flow::testing::PATIENCE;
use crate::frame::{
    BLOOM_BYTES, Body, Counters, DailyLists, IndexEntry, Kind, MAX_RCODES, MAX_TYPES,
    NAME_BLOOM_BYTES, Position, Row, Sampling, Seal,
};
use crate::index::Catalog;
use crate::reads::{Ask, Published, ReadError, Reads, View};
use crate::rollup::{
    EARLY_SEALS_A_DAY, Found, HOUR_MS, Log, LogFault, MonthFile, OPEN_HOUR, Rollups, SealSummary,
    Segment, day_of, month_of, read_month,
};
use crate::segment::{Place, Sealed};
use crate::stats::peak_tests::most_of;

/// 2026-12-03 10:00 UTC, in milliseconds.
pub(super) const OPEN: i64 = 1_796_256_000_000 + 10 * HOUR_MS;

/// A day, in milliseconds.
const DAY_MS: i64 = 24 * HOUR_MS;

/// The days of the stats by default: five years.
pub(super) const STATS_DAYS: i64 = 1_826;

/// The most bytes that a start keeps of each seal of the month files: its summary, its places in
/// the orders of the log, what the replay knows of it, and its end, which retention keeps.
pub(super) const SEAL_BYTES: usize = 512;

/// The most bytes that a start keeps of each day that owes its daily lists, or holds them: the
/// summaries of at most 32 seals that meet it, or the day of its daily lists frame, and its entry.
pub(super) const OWED_DAY_BYTES: usize = 4_096;

/// The most segments that the catalog holds: those that retention keeps at most.
pub(super) const MOST_SEGMENTS: u64 = crate::retention::MAX_SEGMENTS;

/// The heap of a page for each segment that it copied, and for its entries of frames, at most.
const HEAP_ITEM: usize = 128;

/// Counters with every type and every code that a seal holds: the largest seal of a start.
fn worst_counters() -> Counters {
    let mut counters = Counters {
        queries: MAX_TYPES as u64,
        ..Counters::default()
    };
    counters.types = (1..=MAX_TYPES as u16).map(|code| (code, 1)).collect();
    counters.rcodes = (0..MAX_RCODES as u16).map(|code| (code, 1)).collect();
    counters.bands[3] = MAX_TYPES as u64;
    counters
}

/// Write the worst days into the month files of `tree`: `days` whole UTC days before the day of
/// `end`, and the hours of that day before the hour of `end`. Each hour has an ordinary seal at
/// the worst counters. On `early_a_day` fixed UTC hours of each day, an early seal of the same hour
/// at the worst counters comes before it. The seal `n`, in the order of the writes, covers the
/// position that `covers` gives for `n`. No UTC day holds more than [`EARLY_SEALS_A_DAY`] early
/// seals, or 32 seals. The seals written and the bytes of the largest month file.
pub(super) fn worst_days(
    tree: &Tree,
    end: i64,
    days: i64,
    early_a_day: u8,
    covers: impl Fn(u32) -> Option<Position>,
) -> (usize, u64) {
    assert!(early_a_day <= EARLY_SEALS_A_DAY);
    let first = day_of(end) - days * DAY_MS;
    let counters = worst_counters();
    let mut open: Option<((i32, u8), MonthFile)> = None;
    let mut largest = 0;
    let mut written: u32 = 0;
    let mut by_day: BTreeMap<i64, (u8, u32)> = BTreeMap::new();
    let hours =
        u32::try_from((day_of(end) - first) / HOUR_MS + (end - day_of(end)) / HOUR_MS).unwrap();
    for at in 0..hours {
        let hour = first + i64::from(at) * HOUR_MS;
        let month = month_of(hour);
        if open.as_ref().is_none_or(|(held, _)| *held != month) {
            if let Some((_, mut file)) = open.take() {
                file.sync().unwrap();
                largest = largest.max(file.durable_end());
            }
            let found = read_month(tree, month.0, month.1).unwrap();
            let file = MonthFile::open(tree, month.0, month.1, found.as_ref()).unwrap();
            open = Some((month, file));
        }
        // The early seals take fixed hours of the UTC day: 0, 3, 6 and so on for 8 a day.
        let slot = u32::try_from((hour - day_of(hour)) / HOUR_MS).unwrap();
        let has_early = (slot * u32::from(early_a_day)) % 24 < u32::from(early_a_day);
        let (_, file) = open.as_mut().unwrap();
        for early in [true, false]
            .into_iter()
            .filter(|early| has_early || !early)
        {
            let seal = Seal {
                hour,
                hours: 1,
                counters: counters.clone(),
                devices: 1,
                percentiles: Some([1, 2, 3]),
                devices_estimated: false,
                times_estimated: false,
                early,
                purged: false,
                sampling: Sampling::default(),
                origin: Some(first),
                early_parts: 0,
                lists: None,
                covers: covers(written),
                corrections: Vec::new(),
            };
            file.append(&Body::Seal(Box::new(seal))).unwrap();
            written += 1;
            let day = by_day.entry(day_of(hour)).or_default();
            day.0 += u8::from(early);
            day.1 += 1;
        }
    }
    if let Some((_, mut file)) = open.take() {
        file.sync().unwrap();
        largest = largest.max(file.durable_end());
    }
    assert!(
        by_day
            .values()
            .all(|(early, all)| *early <= EARLY_SEALS_A_DAY && *all <= 32),
        "a UTC day past its seals"
    );
    (usize::try_from(written).unwrap(), largest)
}

/// A log that takes no write: a start with no segment closes nothing.
struct NoWrites<'t>(&'t Tree);

impl Log for NoWrites<'_> {
    fn append(&mut self, _: &Body<'_>) -> Result<Position, LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        Err(LogFault::Stop("this log takes no write".to_owned()))
    }

    fn tree(&self) -> &Tree {
        self.0
    }

    fn segment(&self) -> Option<Segment> {
        None
    }
}

/// What a start of the rollups at [`OPEN`] with five years of stats holds past it: the ends of the
/// seals, which retention keeps for the run, and the rollups, with the copies of the days that owe
/// their daily lists. Also whether every file of the read kept no seal, and the capacity of the
/// summaries that it read.
struct Started {
    ends: Vec<(i64, Option<Position>)>,
    rollups: Rollups,
    no_seal: bool,
    capacity: usize,
}

/// Read the month files of `tree` and start the rollups on them with no segment, with the
/// counter of the heap of the thread on. What the start holds, and the most bytes that it held.
fn start_on(tree: &Tree) -> (Started, usize) {
    let (started, most) = most_of(|| {
        let found = Found::read(tree).unwrap();
        let no_seal = found.months.files.iter().all(|file| file.seals.is_empty());
        let capacity = found
            .months
            .files
            .iter()
            .map(|file| file.summaries.capacity())
            .sum();
        let ends = found.seal_ends();
        let rollups = Rollups::start(
            found,
            Vec::new(),
            OPEN,
            OPEN_HOUR,
            u32::try_from(STATS_DAYS).unwrap(),
            &mut NoWrites(tree),
        )
        .unwrap();
        Started {
            ends,
            rollups,
            no_seal,
            capacity,
        }
    });
    (started, usize::try_from(most).unwrap())
}

/// The heap that a start holds of `copies` summaries of one owed day, as expected: a list that
/// grows by doubling from 4, and an entry of the map of the owed days.
fn owed_day_expected(copies: usize) -> usize {
    copies.next_power_of_two().max(4) * size_of::<SealSummary>() + 64
}

/// The heap that a start holds of each stored seal, as expected: its summary, its place in the
/// order of the log and in the order of the file of the last seal, what the replay knows of it,
/// and its end.
const SEAL_EXPECTED: usize = 162;

/// Check the most heap `most` of a start on `stored` seals of the month files, the largest of
/// them `largest` bytes, with `days` days that owe or hold their daily lists, against the two
/// parts of the bound, and print its figures. The bound allows one month file read whole, which
/// the peak does not hold: a read of a start keeps no bytes of a file, and the peak comes after
/// the copies of the owed days. So the figures of a seal and of a day come from the whole peak.
fn check_the_bound(most: usize, started: &Started, stored: usize, days: usize, largest: u64) {
    let file = usize::try_from(largest).unwrap();
    let owed = started.rollups.owed_copies();
    let copies: usize = owed.iter().map(|(_, copies)| copies).sum();
    let owed_expected: usize = owed.iter().map(|(_, n)| owed_day_expected(*n)).sum();
    eprintln!(
        "a summary takes {} bytes, and the read kept room for {} of them",
        size_of::<SealSummary>(),
        started.capacity
    );
    eprintln!(
        "{stored} stored seals, {} owed days with {copies} copies, {days} days that owe or hold \
         their lists: the start held {most} bytes at most, beside a largest file of {file}",
        owed.len()
    );
    eprintln!(
        "{} bytes a stored seal with the owed days at {owed_expected}, {} bytes a day with the \
         stored seals at {SEAL_EXPECTED} each",
        most.saturating_sub(owed_expected) / stored,
        most.saturating_sub(stored * SEAL_EXPECTED) / days.max(1)
    );
    assert!(
        most <= stored * SEAL_BYTES + days * OWED_DAY_BYTES + file,
        "{most} bytes for {stored} seals, {days} days and a file of {file}"
    );
}

/// The worst five years of seals: 24 hourly seals and 8 early seals on each of 1,856 whole UTC
/// days, the 1,826 days of the stats and 30 days before them that the oldest month file can hold,
/// and on the day of the open hour its 10 hours before it with 4 early seals: 59,406 seals. A start
/// keeps a summary of each seal and no seal, 512 bytes a stored seal at most with its place in the
/// order of the log, what the replay knows of it and its end, which retention keeps for the run.
/// The 1,827 days of the stats from the day of the open hour owe their daily lists, and take
/// 4 KiB a day at most for their copies, until their lists are written. One month file is read
/// whole at a time beside them. Break: keep each seal in the read of a start too, as before, with
/// no counters of types and codes, or reserve room for 744 copies on each day that owes.
#[test]
fn the_start_keeps_a_summary_of_each_seal_of_the_worst_five_years() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let (written, largest) = worst_days(&tree, OPEN, STATS_DAYS + 30, EARLY_SEALS_A_DAY, |n| {
        Some(Position {
            segment: 1,
            frame: n,
        })
    });
    let (started, most) = start_on(&tree);
    check_the_bound(most, &started, written, 1_827, largest);
    assert_eq!(written, 1_856 * 32 + 10 + 4);
    assert_eq!(started.ends.len(), written);
    // Each day of the stats owes its lists, with a copy of each of its seals.
    let owed = started.rollups.owed_copies();
    let open_day = day_of(OPEN);
    let first = open_day - STATS_DAYS * DAY_MS;
    assert_eq!(owed.len(), 1_827);
    assert_eq!(owed.first().map(|(day, _)| *day), Some(first));
    assert!(
        owed.iter()
            .all(|(day, copies)| *copies == if *day == open_day { 14 } else { 32 }),
        "{owed:?}"
    );
    assert_eq!(owed.iter().map(|(_, copies)| copies).sum::<usize>(), 58_446);
    assert!(started.no_seal, "a file of the read kept a seal");
}

/// Write the seals `seals` and the daily lists of the days `listed` into the month files of
/// `tree`, each into the file of its month. The bytes of the largest month file.
fn write_months(tree: &Tree, seals: Vec<Seal>, listed: impl Iterator<Item = i64>) -> u64 {
    let lists = crate::rollup::OwnedLists::default();
    let mut frames: Vec<((i32, u8), Body<'_>)> = seals
        .into_iter()
        .map(|seal| (month_of(seal.hour), Body::Seal(Box::new(seal))))
        .collect();
    frames.extend(listed.map(|day| {
        let body = Body::DailyLists(Box::new(DailyLists {
            day,
            missing: 0,
            named: [0; 3],
            origin: None,
            lists: lists.view(),
        }));
        (month_of(day), body)
    }));
    frames.sort_by_key(|(month, _)| *month);
    let mut largest = 0;
    for chunk in frames.chunk_by(|a, b| a.0 == b.0) {
        let (year, month) = chunk[0].0;
        let mut file = MonthFile::open(tree, year, month, None).unwrap();
        for (_, body) in chunk {
            file.append(body).unwrap();
        }
        file.sync().unwrap();
        largest = largest.max(file.durable_end());
    }
    largest
}

/// Runs of empty hours of 720 hours, back to back, from 10:00 UTC of the day 1,856 days before the
/// day of [`OPEN`] to 10:00 UTC of the day before it: 61 runs and a last run of 600 hours. Then the
/// 24 hourly seals of the last day before [`OPEN`]. 86 seals in all, each covering the next frame.
fn runs_to_the_open_hour() -> Vec<Seal> {
    let start = OPEN - 1_856 * DAY_MS;
    let end = OPEN - DAY_MS;
    let mut hours: Vec<(i64, u32)> = Vec::new();
    let mut at = start;
    while at < end {
        let run = u32::try_from(((end - at) / HOUR_MS).min(720)).unwrap();
        hours.push((at, run));
        at += i64::from(run) * HOUR_MS;
    }
    assert_eq!(hours.len(), 62);
    assert_eq!(hours.last().map(|(_, run)| *run), Some(600));
    hours.extend((0..24).map(|n| (end + n * HOUR_MS, 1)));
    hours
        .into_iter()
        .zip(0..)
        .map(|((hour, run), frame)| Seal {
            hour,
            hours: run,
            counters: Counters {
                queries: u64::from(run == 1),
                ..Counters::default()
            },
            devices: u64::from(run == 1),
            percentiles: None,
            devices_estimated: false,
            times_estimated: false,
            early: false,
            purged: false,
            sampling: Sampling::default(),
            origin: Some(start),
            early_parts: 0,
            lists: None,
            covers: Some(Position { segment: 1, frame }),
            corrections: Vec::new(),
        })
        .collect()
}

/// A run of empty hours is one stored seal, but each day that it meets owes its daily lists and
/// takes a copy of it, so the copies are bounded by the days, not by the seals. 86 stored seals put
/// 1,911 copies into the 1,827 days of the stats: one on each day, two on the 61 days where one run
/// ends and the next begins, 15 on the day before the open hour, where the last run ends before
/// 14 hourly seals, and 10 on the day of the open hour. The start holds them within 512 bytes a
/// stored seal and 4 KiB a day. Break: a run owes only its first day.
#[test]
fn a_run_of_empty_hours_takes_one_copy_in_each_day_that_it_meets() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let largest = write_months(&tree, runs_to_the_open_hour(), std::iter::empty());
    let (started, most) = start_on(&tree);
    check_the_bound(most, &started, 86, 1_827, largest);
    let owed = started.rollups.owed_copies();
    let open_day = day_of(OPEN);
    assert_eq!(owed.len(), 1_827);
    let twice = owed.iter().filter(|(_, copies)| *copies == 2).count();
    assert_eq!(twice, 61);
    assert_eq!(owed.last(), Some(&(open_day, 10)));
    assert_eq!(owed[owed.len() - 2], (open_day - DAY_MS, 15));
    assert_eq!(owed.iter().map(|(_, copies)| copies).sum::<usize>(), 1_911);
}

/// The same runs with the daily lists of each of their 1,856 days before the day of the open hour
/// written: the start keeps the day of each daily lists frame, and only the day of the open hour
/// owes its lists, with its 10 hourly seals. The days that hold their lists count in the part of
/// the days: 4 KiB a day at most, beside 512 bytes a stored seal. Break: owe the days that hold
/// their lists too.
#[test]
fn the_days_that_hold_their_lists_owe_nothing_and_stay_within_their_part() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let open_day = day_of(OPEN);
    let first = open_day - 1_856 * DAY_MS;
    let listed = (0..1_856).map(|n| first + n * DAY_MS);
    let largest = write_months(&tree, runs_to_the_open_hour(), listed);
    let (started, most) = start_on(&tree);
    check_the_bound(most, &started, 86, 1_857, largest);
    assert_eq!(started.rollups.owed_copies(), vec![(open_day, 10)]);
}

/// The client of the rows of a page over the catalog at its most: no entry of the catalog holds
/// it in its bloom.
const ABSENT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));

/// Fill `catalog` to its most segments, each sealed with one frame of one row before
/// `before`, and none with a client in its bloom. The files are not made: a page that asks for a
/// client passes over each of them by its bloom.
pub(super) fn catalog_at_its_most(catalog: &Catalog, before: i64) {
    for number in 1..=MOST_SEGMENTS {
        let at = before - i64::try_from(MOST_SEGMENTS - number).unwrap() * 1_000 - 1_000;
        let entry = IndexEntry {
            kind: Kind::Rows,
            number: 1,
            offset: 64,
            length: 64,
            first_id: number,
            last_id: number,
            min_at: at,
            max_at: at,
            min_elapsed_us: 1_000,
            max_elapsed_us: 1_000,
            rows: 1,
            with_name: 0,
            with_client: 0,
            name_bloom: [0; NAME_BLOOM_BYTES],
            client_bloom: [0; BLOOM_BYTES],
            bands: [0; BANDS],
        };
        catalog.sealed(
            &Sealed {
                place: Place::of_day(at, u32::try_from(number).unwrap()).unwrap(),
                entries: vec![entry],
                damaged: false,
            },
            number,
        );
    }
    assert_eq!(catalog.len(), usize::try_from(MOST_SEGMENTS).unwrap());
}

/// The rows that wait, in one chunk of the snapshot of a page.
type Chunk = Vec<Row<'static>>;

/// Start a page of the rows of [`ABSENT`], newest first, on a thread of `reads` with the catalog at
/// its most, with the counter of the heap of that thread on. One row waits at `at`, past each
/// segment. Where `hold`, the page says on its sender that it decodes that row, with its copy and
/// its heap held, and waits for its receiver for [`PATIENCE`] at most. The page and the most bytes
/// that its thread held.
pub(super) fn page_of_the_most(
    reads: &Arc<Reads>,
    at: i64,
    hold: Option<(Sender<()>, Receiver<()>)>,
) -> Receiver<(Result<Page, ReadError>, usize)> {
    let mut row = crate::reads::testing::row(MOST_SEGMENTS + 1, at, 1);
    row.client = None;
    let published = Arc::new(Published {
        open: None,
        frames: Vec::new(),
        names: None,
        synced: Some(MOST_SEGMENTS),
        chunks: vec![vec![row]],
        issued: MOST_SEGMENTS + 1,
    });
    let held = Arc::clone(reads);
    reads
        .run(move |slot| {
            let views = Mutex::new(0_u32);
            let view: &View<'_, Chunk> = &|chunk: &Chunk| {
                let seen = {
                    let mut seen = views.lock().unwrap();
                    *seen += 1;
                    *seen
                };
                // The first two views find the ceiling of the snapshot and the range of the
                // chunk, before the heap. The third decodes the chunk, with the heap made.
                if seen == 3
                    && let Some((held, release)) = &hold
                {
                    held.send(()).unwrap();
                    release
                        .recv_timeout(PATIENCE)
                        .expect("the test releases the page");
                }
                chunk.clone()
            };
            let filter = Filter {
                client: Some(ABSENT),
                ..Filter::default()
            };
            let ask = Ask {
                from: i64::MIN,
                to: i64::MAX,
                order: Order {
                    sort: Sort::Time,
                    direction: Direction::Descending,
                },
                cursor: Cursor::Newest,
                limit: 100,
                filter: &filter,
            };
            let take = || Arc::clone(&published);
            let (page, most) = most_of(|| held.page(slot, &take, view, &ask));
            let views = *views.lock().unwrap();
            assert_eq!(
                views, 3,
                "the page decodes the chunk after its heap is made"
            );
            (page, usize::try_from(most).unwrap())
        })
        .unwrap()
}

/// A page over the catalog at its most segments, 32,768, copies each of them and makes its heap
/// once: 128 bytes for each segment that it copied, and 2 MiB for the entries of the frames of
/// the segments that it opens, beside its copy of the catalog. Break: lift the entries of
/// `Bounds::PAGE`, or the room of the heap for the segments.
#[test]
fn the_heap_of_a_page_holds_its_bound_at_the_most_segments() {
    let root = tempfile::tempdir().unwrap();
    let tree =
        Arc::new(Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap());
    let reads = Arc::new(Reads::new(tree, Catalog::default()));
    catalog_at_its_most(reads.catalog(), OPEN);
    let (page, most) = page_of_the_most(&reads, OPEN, None)
        .recv_timeout(PATIENCE)
        .expect("the page answers");
    let page = page.unwrap();
    assert!(page.rows.is_empty(), "no row holds the client");
    let segments = usize::try_from(MOST_SEGMENTS).unwrap();
    let copy = segments * size_of::<crate::index::SegmentEntry>();
    let heap = most.saturating_sub(copy);
    eprintln!(
        "a page over {segments} segments held {most} bytes at most: a copy of {copy} and {heap} more"
    );
    // The heap that the table of memory gives a page, 4 MiB for the segments and 2 MiB for the
    // entries, and 64 KiB for the rest of the page.
    let bound = segments * HEAP_ITEM + (2 << 20) + (64 << 10);
    assert!(heap <= bound, "{heap} bytes past the copy, past {bound}");
}
