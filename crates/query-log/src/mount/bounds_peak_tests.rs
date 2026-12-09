//! Two bounds of the memory of the store that only the counter of the heap of one thread can
//! measure: the seals that a start of the rollups keeps, and the heap of a page at the most
//! segments that its copy of the catalog can hold. The helpers that set them up also serve the
//! child of the peak, in `peak_tests`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

use crate::bands::BANDS;
use crate::durable::Tree;
use crate::filter::Filter;
use crate::flow::testing::PATIENCE;
use crate::frame::{
    BLOOM_BYTES, Body, Counters, IndexEntry, Kind, MAX_RCODES, MAX_TYPES, NAME_BLOOM_BYTES,
    Position, Row, Sampling, Seal,
};
use crate::index::Catalog;
use crate::page::{Cursor, Direction, Order, Page, Sort};
use crate::reads::{Ask, Published, ReadError, Reads, View};
use crate::rollup::{HOUR_MS, MonthFile, Months, month_of, read_month};
use crate::segment::{Place, Sealed};
use crate::stats::peak_tests::most_of;

/// 2026-12-03 10:00 UTC, in milliseconds.
pub(super) const OPEN: i64 = 1_796_256_000_000 + 10 * HOUR_MS;

/// A day, in milliseconds.
const DAY_MS: i64 = 24 * HOUR_MS;

/// The days of the stats by default: five years.
pub(super) const STATS_DAYS: i64 = 1_826;

/// The most bytes that a start keeps of each seal, with no counters of types and codes: the seal
/// in place, 1,048 bytes, in a list that grows by doubling. The table of memory says 0.5 KiB, which
/// only a smaller key of each seal meets: this bound holds until the summary keeps one.
const SEAL_BYTES: usize = 1_536;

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

/// Write the hourly seals of `days` days before the hour of `end` into the month files of `tree`,
/// each with the worst counters, and each covering the position that `covers` gives for its
/// number. The seals written and the bytes of the largest month file.
pub(super) fn worst_seals(
    tree: &Tree,
    end: i64,
    days: i64,
    covers: impl Fn(u32) -> Option<Position>,
) -> (usize, u64) {
    let first = end.div_euclid(HOUR_MS) * HOUR_MS - days * DAY_MS;
    let counters = worst_counters();
    let mut open: Option<((i32, u8), MonthFile)> = None;
    let mut largest = 0;
    let hours = u32::try_from(days * 24).unwrap();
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
        let seal = Seal {
            hour,
            hours: 1,
            counters: counters.clone(),
            devices: 1,
            percentiles: Some([1, 2, 3]),
            devices_estimated: false,
            times_estimated: false,
            early: false,
            purged: false,
            sampling: Sampling::default(),
            origin: Some(first),
            early_parts: 0,
            lists: None,
            covers: covers(at),
            corrections: Vec::new(),
        };
        let (_, file) = open.as_mut().unwrap();
        file.append(&Body::Seal(Box::new(seal))).unwrap();
    }
    if let Some((_, mut file)) = open.take() {
        file.sync().unwrap();
        largest = largest.max(file.durable_end());
    }
    (usize::try_from(hours).unwrap(), largest)
}

/// Month files of 1,826 days of hourly seals at the worst counters: the read of a start keeps
/// at most 1,536 bytes of each seal, with no counters of types and codes, beside one month file
/// read whole at a time. Break: keep the counters of types and codes of each seal in the summary.
#[test]
fn the_start_keeps_each_seal_of_five_years_with_no_counters() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    let (written, largest) = worst_seals(&tree, OPEN, STATS_DAYS, |at| {
        Some(Position {
            segment: 1,
            frame: at,
        })
    });
    let (summary, most) = most_of(|| Months::summary(&tree).unwrap());
    let seals: usize = summary.files.iter().map(|file| file.seals.len()).sum();
    assert_eq!(seals, written);
    assert_eq!(seals, 1_826 * 24);
    let most = usize::try_from(most).unwrap();
    let file = usize::try_from(largest).unwrap();
    let kept: usize = summary
        .files
        .iter()
        .map(|file| file.seals.capacity() * size_of::<(u32, Seal)>())
        .sum();
    eprintln!(
        "a seal kept takes {} bytes in place, and the seals kept {kept} bytes",
        size_of::<(u32, Seal)>()
    );
    eprintln!(
        "{seals} seals: the read held {most} bytes at most, {} a seal past the largest file of {file}",
        most.saturating_sub(file) / seals
    );
    assert!(
        most <= seals * SEAL_BYTES + file,
        "{most} bytes for {seals} seals and a file of {file}"
    );
    // The seals are those of a start: with their counts of questions and no counters of types.
    assert!(summary.files.iter().all(|file| {
        file.seals
            .iter()
            .all(|(_, seal)| seal.counters.types.is_empty() && seal.counters.queries > 0)
    }));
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
        catalog.sealed(&Sealed {
            place: Place::of_day(at, u32::try_from(number).unwrap()).unwrap(),
            number,
            entries: vec![entry],
            size: 4_096,
            damaged: false,
        });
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
