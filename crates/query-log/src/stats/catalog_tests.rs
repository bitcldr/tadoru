//! The catalog of the month files: when it reads a file again, a torn tail and the marks, the
//! hook between the scan and its second `fstat`, a seal past its bound, the charges of the
//! summaries, a read that holds old summaries, and the count of the seals of each day.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::StatsError;
use super::catalog::{
    CATALOG_BYTES, Catalog, DAILY_READ_BYTES, SEAL_READ_BYTES, SEALS_A_DAY, Summary,
};
use crate::durable::Tree;
use crate::frame::{
    self, Body, Correction, Counters, DailyLists, MAX_HEADER, MAX_UNPACKED, Mark, Position,
    SEAL_UNPACKED_BYTES, Sampling, Seal,
};
use crate::keep_out::Hold;
use crate::rollup::{
    DAY_CORRECTION_BYTES, DAY_MS, HOUR_MS, MonthFile, OwnedLists, month_of, month_path, read_month,
};

/// 2026-12-03 00:00 UTC, in milliseconds.
const DAY: i64 = 1_796_256_000_000;
const DECEMBER: (i32, u8) = (2026, 12);
const NOVEMBER: (i32, u8) = (2026, 11);
const OCTOBER: (i32, u8) = (2026, 10);

pub(super) fn store() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(
        root.path(),
        "telemetry",
        Arc::new(|| Ok(Some(Box::new(()) as Hold))),
    )
    .unwrap();
    (root, tree)
}

pub(super) fn path_of(root: &Path, month: (i32, u8)) -> PathBuf {
    let path = root.join("telemetry").join(month_path(month.0, month.1));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

/// The seal of the hour that starts at `hour`, covering frame `frame` of segment 1.
pub(super) fn seal(hour: i64, frame: u32) -> Seal {
    Seal {
        hour,
        hours: 1,
        counters: Counters {
            queries: 2,
            ..Counters::default()
        },
        devices: 1,
        percentiles: Some([1, 2, 3]),
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        lists: None,
        covers: Some(Position { segment: 1, frame }),
        corrections: Vec::new(),
        sampling: Sampling::default(),
        origin: None,
        early_parts: 0,
    }
}

pub(super) fn sealed(seal: Seal) -> Body<'static> {
    Body::Seal(Box::new(seal))
}

/// The frame `number` of a seal of `hour` of `len` bytes, covering a frame from `from` on: a
/// refill of the same length with other bytes.
fn of_len(number: u32, hour: i64, len: usize, from: u32) -> Vec<u8> {
    (from..from + 500)
        .map(|covers| frame::write(number, &sealed(seal(hour, covers))).unwrap())
        .find(|frame| frame.len() == len)
        .expect("a frame of the length")
}

/// Append `bodies` to the month file of `month`, as the writer does, and sync them.
pub(super) fn write(tree: &Tree, month: (i32, u8), bodies: &[Body<'_>]) {
    let found = read_month(tree, month.0, month.1).unwrap();
    let mut file = MonthFile::open(tree, month.0, month.1, found.as_ref()).unwrap();
    for body in bodies {
        file.append(body).unwrap();
    }
    file.sync().unwrap();
}

/// The paths that the scans of the catalog read, through its hook.
fn scans(catalog: &mut Catalog) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&seen);
    catalog.between = Some(Box::new(move |path: &str| {
        into.lock().unwrap().push(path.to_owned())
    }));
    seen
}

fn taken(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    std::mem::take(&mut *seen.lock().unwrap())
}

/// The first hours of the seals of each summary, in its order.
fn hours(files: &[Arc<Summary>]) -> Vec<Vec<i64>> {
    files
        .iter()
        .map(|file| file.seals.iter().map(|seal| seal.hour()).collect())
        .collect()
}

/// The floor of a catalog that keeps 400 days, at [`DAY`].
const FLOOR: i64 = DAY - 400 * DAY_MS;

/// Each summary holds a charge of what its lists hold, and the count of the catalog is the sum
/// of the charges that live.
fn charges_hold(catalog: &Catalog, held: &[&[Arc<Summary>]]) {
    let mut live: Vec<&Arc<Summary>> = held.iter().flat_map(|files| files.iter()).collect();
    live.extend(catalog.files.iter());
    live.sort_by_key(|file| Arc::as_ptr(file));
    live.dedup_by_key(|file| Arc::as_ptr(file));
    for file in &live {
        assert_eq!(file.charge.bytes(), file.bytes(), "{:?}", file.month);
    }
    let sum: usize = live.iter().map(|file| file.charge.bytes()).sum();
    assert_eq!(catalog.charged.load(Ordering::Acquire), sum);
}

/// The catalog reads a month file once, and again only after an append, a cut, a cut and
/// a refill of other bytes to the same length, or a rename over it. It drops a deleted file, and
/// the charge of the summary with it. Break: keep a summary by its length alone.
#[test]
fn the_catalog_reads_a_file_again_only_after_it_changes() {
    let (root, tree) = store();
    write(
        &tree,
        DECEMBER,
        &[sealed(seal(DAY, 7)), sealed(seal(DAY + HOUR_MS, 8))],
    );
    let path = path_of(root.path(), DECEMBER);
    let two = std::fs::read(&path).unwrap();
    let mut catalog = Catalog::new(400);
    let seen = scans(&mut catalog);
    let first = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(hours(&first), vec![vec![DAY, DAY + HOUR_MS]]);
    assert_eq!(taken(&seen).len(), 1);
    // Nothing changed: the same summary, with no scan.
    let again = catalog.refresh(&tree, FLOOR).unwrap();
    assert!(Arc::ptr_eq(&first[0], &again[0]));
    assert!(taken(&seen).is_empty());
    // An append.
    write(&tree, DECEMBER, &[sealed(seal(DAY + 2 * HOUR_MS, 9))]);
    let three = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(hours(&three)[0].len(), 3);
    assert_eq!(taken(&seen).len(), 1);
    // A cut back to the two frames.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(two.len() as u64)
        .unwrap();
    assert_eq!(hours(&catalog.refresh(&tree, FLOOR).unwrap())[0].len(), 2);
    assert_eq!(taken(&seen).len(), 1);
    // A refill in place to the same length with other bytes: the head of the last frame tells.
    let one = frame::write(0, &sealed(seal(DAY, 7))).unwrap();
    let other = [
        one.clone(),
        of_len(1, DAY + HOUR_MS, two.len() - one.len(), 9),
    ]
    .concat();
    assert_ne!(other, two);
    std::fs::write(&path, &other).unwrap();
    let refilled = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(taken(&seen).len(), 1);
    assert_ne!(
        refilled[0].seals[1].key().covers,
        Some(Position {
            segment: 1,
            frame: 8
        })
    );
    // A rename over it of the same bytes: its identity changed.
    let aside = root.path().join("telemetry/rollups/aside");
    std::fs::write(&aside, &other).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(taken(&seen).len(), 1);
    charges_hold(&catalog, &[&first, &three, &refilled]);
    // A delete drops it, and the count of the charges goes to 0 once nothing holds it.
    std::fs::remove_file(&path).unwrap();
    drop((first, again, three, refilled));
    assert!(catalog.refresh(&tree, FLOOR).unwrap().is_empty());
    assert_eq!(catalog.charged.load(Ordering::Acquire), 0);
}

/// A torn tail of the current month that no append follows keeps each day of the month
/// not exact at each read. The end of the write ends it, as the next scan reads the frame. A
/// mark of a day of another month makes that day not exact, and a mark of a month each of its
/// days. Break: cache a torn tail as read.
#[test]
fn a_torn_tail_and_the_marks_make_their_days_not_exact() {
    let (root, tree) = store();
    write(&tree, DECEMBER, &[sealed(seal(DAY, 7))]);
    let path = path_of(root.path(), DECEMBER);
    let whole = std::fs::read(&path).unwrap();
    let next = frame::write(1, &sealed(seal(DAY + HOUR_MS, 8))).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&path, &torn).unwrap();
    let november = month_of(DAY - 20 * DAY_MS);
    assert_eq!(november, NOVEMBER);
    write(
        &tree,
        NOVEMBER,
        &[
            sealed(seal(DAY - 20 * DAY_MS, 3)),
            Body::Mark(Mark::Day(DAY - 20 * DAY_MS)),
        ],
    );
    write(
        &tree,
        OCTOBER,
        &[Body::Mark(Mark::Month {
            year: 2026,
            month: 10,
        })],
    );
    let mut catalog = Catalog::new(400);
    let seen = scans(&mut catalog);
    for _ in 0..2 {
        let files = catalog.refresh(&tree, FLOOR).unwrap();
        let december = files.iter().find(|file| file.month == DECEMBER).unwrap();
        assert!(december.faults.torn && !december.faults.damaged);
        assert_eq!(december.seals.len(), 1);
        assert!(
            files
                .iter()
                .any(|file| file.day_not_exact(DAY + 10 * DAY_MS))
        );
    }
    // The torn file holds only its valid frames, so each read scans it again.
    assert_eq!(taken(&seen).len(), 4);
    // The write ends.
    torn.extend_from_slice(&next[next.len() / 2..]);
    std::fs::write(&path, &torn).unwrap();
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(taken(&seen), vec![month_path(2026, 12)]);
    let exact = |day: i64| !files.iter().any(|file| file.day_not_exact(day));
    let december = files.iter().find(|file| file.month == DECEMBER).unwrap();
    assert!(!december.faults.torn && december.seals.len() == 2);
    assert!(exact(DAY) && exact(DAY + 10 * DAY_MS));
    assert!(!exact(DAY - 20 * DAY_MS) && exact(DAY - 19 * DAY_MS));
    assert!(!exact(DAY - 50 * DAY_MS) && !exact(DAY - 40 * DAY_MS));
    charges_hold(&catalog, &[]);
}

/// Through the hook between the scan and its second `fstat`: a cut during the scan, a cut
/// and a refill of the same bytes, and a refill of other bytes of the same length. Each answer
/// holds the seals on the disk, at once or at the next read, and three scans that change give
/// `Busy` with the catalog as it was. Break: skip the second `fstat`.
#[test]
fn a_file_that_changes_during_its_scan_is_scanned_again() {
    let (root, tree) = store();
    write(
        &tree,
        DECEMBER,
        &[sealed(seal(DAY, 7)), sealed(seal(DAY + HOUR_MS, 8))],
    );
    let path = path_of(root.path(), DECEMBER);
    let two = std::fs::read(&path).unwrap();
    let one = frame::write(0, &sealed(seal(DAY, 7))).unwrap();
    let mut catalog = Catalog::new(400);
    // A cut during the first scan: the second scan holds the one seal left.
    let (cut, at) = (one.clone(), path.clone());
    let mut once = true;
    catalog.between = Some(Box::new(move |_: &str| {
        if std::mem::take(&mut once) {
            std::fs::write(&at, &cut).unwrap();
        }
    }));
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![DAY]]
    );
    // A cut and a refill of the same bytes: the same extent, which the scan read.
    std::fs::write(&path, &two).unwrap();
    let (same, at) = (two.clone(), path.clone());
    catalog.between = Some(Box::new(move |_: &str| {
        std::fs::write(&at, &same[..10]).unwrap();
        std::fs::write(&at, &same).unwrap();
    }));
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![DAY, DAY + HOUR_MS]]
    );
    // A refill of other bytes of the same length, after the scan read the old ones: the next
    // read finds the other head of the last frame, and scans again.
    let second = two.len() - one.len();
    let read = [one.clone(), of_len(1, DAY + HOUR_MS, second, 9)].concat();
    let other = [one.clone(), of_len(1, DAY + 2 * HOUR_MS, second, 9)].concat();
    assert_ne!(read, two);
    std::fs::write(&path, &read).unwrap();
    let (refill, at) = (other.clone(), path.clone());
    let mut once = true;
    catalog.between = Some(Box::new(move |_: &str| {
        if std::mem::take(&mut once) {
            std::fs::write(&at, &refill).unwrap();
        }
    }));
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![DAY, DAY + HOUR_MS]]
    );
    catalog.between = None;
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![DAY, DAY + 2 * HOUR_MS]]
    );
    // A file that grows during each of three scans.
    let before = catalog.files.clone();
    write(&tree, DECEMBER, &[sealed(seal(DAY + 4 * HOUR_MS, 10))]);
    let at = path.clone();
    catalog.between = Some(Box::new(move |_: &str| {
        let mut bytes = std::fs::read(&at).unwrap();
        bytes.push(0);
        std::fs::write(&at, &bytes).unwrap();
    }));
    assert!(matches!(
        catalog.refresh(&tree, FLOOR),
        Err(StatsError::Busy)
    ));
    assert!(Arc::ptr_eq(&before[0], &catalog.files[0]));
    charges_hold(&catalog, &[]);
}

/// The corrections of a seal that `count` random counters make, each of its own hour before
/// `hour`.
fn corrections(rng: &mut StdRng, hour: i64, count: usize) -> Vec<Correction> {
    (0..count)
        .map(|at| Correction {
            hour: hour - (count - at) as i64 * HOUR_MS,
            counters: Counters {
                queries: rng.random(),
                types: (1..60u16)
                    .map(|code| (code, rng.random_range(1..u64::MAX)))
                    .collect(),
                bands: std::array::from_fn(|_| rng.random()),
                ..Counters::default()
            },
            sampling: Sampling::default(),
        })
        .collect()
}

/// The bound of a seal frame that a read takes is 39.25 KiB. A seal frame past it is
/// damage: the catalog keeps nothing of it, its month is not exact, and the seals after it are
/// kept. Break: take the bound of a daily lists frame for a seal.
#[test]
fn a_seal_frame_past_its_bound_is_damage() {
    assert_eq!(SEAL_READ_BYTES, 40_192);
    assert_eq!(
        SEAL_READ_BYTES,
        MAX_HEADER + (8 << 10) + DAY_CORRECTION_BYTES
    );
    let (_root, tree) = store();
    let mut rng = StdRng::seed_from_u64(17);
    let mut large = seal(DAY + HOUR_MS, 8);
    large.corrections = corrections(&mut rng, DAY, 100);
    let len = frame::write(1, &sealed(large.clone())).unwrap().len();
    assert!(len > SEAL_READ_BYTES && len <= DAILY_READ_BYTES, "{len}");
    write(
        &tree,
        DECEMBER,
        &[
            sealed(seal(DAY, 7)),
            sealed(large),
            sealed(seal(DAY + 2 * HOUR_MS, 9)),
        ],
    );
    let mut catalog = Catalog::new(400);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(hours(&files), vec![vec![DAY, DAY + 2 * HOUR_MS]]);
    assert!(files[0].faults.damaged && files[0].day_not_exact(DAY + 20 * DAY_MS));
}

/// The days of 24 months, the first of each, up to November 2026.
fn first_days() -> Vec<i64> {
    let mut days = Vec::new();
    let mut day = DAY - 3 * DAY_MS;
    while days.len() < 24 {
        let (year, month) = month_of(day);
        let first = crate::rollup::month_days(year, month).0;
        days.push(first);
        day = first - DAY_MS;
    }
    days.reverse();
    days
}

/// The charge of each summary is what its lists hold, and the count of the
/// catalog is the sum of the charges that live. A read that stalls holds the summaries of 24
/// month files while marks change each file, and a refresh replaces all of them: the count holds
/// the old and the new. A refresh past a smaller limit is busy and changes nothing. Once the read
/// ends, the count falls to the current catalog, and the next refresh goes. Twice the worst
/// catalog fits the bound. Break: take the charge out of the count when a summary leaves the
/// catalog, not when it drops.
#[test]
fn the_charges_count_each_summary_that_lives() {
    let worst = 3_652 * usize::from(SEALS_A_DAY) * 56
        + 3_652 * 32
        + 3_652 * 16
        + 131 * size_of::<Summary>();
    assert!(2 * worst <= CATALOG_BYTES, "{worst}");
    let (_root, tree) = store();
    let days = first_days();
    for day in &days {
        let month = month_of(*day);
        write(
            &tree,
            month,
            &[sealed(seal(*day, 7)), sealed(seal(*day + HOUR_MS, 8))],
        );
    }
    let floor = days[0] - DAY_MS;
    let mut catalog = Catalog::new(800);
    let stalled = catalog.refresh(&tree, floor).unwrap();
    assert_eq!(stalled.len(), 24);
    charges_hold(&catalog, &[]);
    let old = catalog.charged.load(Ordering::Acquire);
    for day in &days {
        write(
            &tree,
            month_of(*day),
            &[Body::Mark(Mark::Day(*day + DAY_MS))],
        );
    }
    let new = catalog.refresh(&tree, floor).unwrap();
    assert!(
        new.iter()
            .zip(&stalled)
            .all(|(new, old)| !Arc::ptr_eq(new, old))
    );
    let both = catalog.charged.load(Ordering::Acquire);
    assert!(both > old + old / 2, "{both} {old}");
    charges_hold(&catalog, &[&stalled]);
    // A limit that holds what lives, and little more.
    catalog.limit = both + 64;
    for day in &days {
        write(
            &tree,
            month_of(*day),
            &[Body::Mark(Mark::Day(*day + 2 * DAY_MS))],
        );
    }
    assert!(matches!(
        catalog.refresh(&tree, floor),
        Err(StatsError::Busy)
    ));
    assert!(
        catalog
            .files
            .iter()
            .zip(&new)
            .all(|(file, new)| Arc::ptr_eq(file, new))
    );
    assert_eq!(catalog.charged.load(Ordering::Acquire), both);
    drop(stalled);
    charges_hold(&catalog, &[&new]);
    drop(new);
    let current = catalog.charged.load(Ordering::Acquire);
    assert!(current < both, "{current} {both}");
    catalog.limit = CATALOG_BYTES;
    let files = catalog.refresh(&tree, floor).unwrap();
    assert!(files.iter().all(|file| file.marked.len() == 2));
    charges_hold(&catalog, &[&files]);
}

/// The seals of each hour of `days` days from `first`, the frame of each its place.
fn hours_from(first: i64, days: i64) -> Vec<Body<'static>> {
    (0..days * 24)
        .map(|at| sealed(seal(first + at * HOUR_MS, at as u32)))
        .collect()
}

/// A start rebuilds 45 days of hours over two months into one
/// month file: the catalog keeps each of its 1,080 seals, and refuses no day. A foreign file
/// with 34 keys of one day: that day alone is not exact. A move of the floor on drops the old
/// entries with no scan, and a move back scans each file again. Break: count the seals of a day
/// by file.
#[test]
fn the_count_of_a_day_takes_its_seals_across_the_files() {
    let (_root, tree) = store();
    let first = DAY - 45 * DAY_MS;
    write(&tree, DECEMBER, &hours_from(first, 45));
    let mut catalog = Catalog::new(400);
    let seen = scans(&mut catalog);
    let mut files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(files[0].seals.len(), 1_080);
    assert!(files[0].refused.is_empty());
    assert!((0..45).all(|day| !files[0].day_not_exact(first + day * DAY_MS)));
    // A foreign file: 34 seals of one day, each of its own key.
    let foreign = DAY - 60 * DAY_MS;
    assert_eq!(month_of(foreign), OCTOBER);
    let keys: Vec<Body<'static>> = (0..34u32)
        .map(|at| sealed(seal(foreign + i64::from(at % 24) * HOUR_MS, 1_000 + at)))
        .collect();
    write(&tree, OCTOBER, &keys);
    files = catalog.refresh(&tree, FLOOR).unwrap();
    let october = files.iter().find(|file| file.month == OCTOBER).unwrap();
    assert_eq!(october.seals.len(), usize::from(SEALS_A_DAY));
    let exact = |day: i64| !files.iter().any(|file| file.day_not_exact(day));
    assert!(!exact(foreign) && exact(foreign + DAY_MS) && exact(foreign - DAY_MS));
    assert!(exact(first));
    // The same seals in a second file count once: the November file holds a copy of a day.
    write(&tree, NOVEMBER, &hours_from(first, 1));
    files = catalog.refresh(&tree, FLOOR).unwrap();
    assert!(
        files
            .iter()
            .all(|file| file.refused.len() == usize::from(file.month == OCTOBER))
    );
    taken(&seen);
    // The floor moves on past the first ten days: their seals go with no scan, but the file
    // that left out a seal is scanned again.
    let later = first + 10 * DAY_MS;
    files = catalog.refresh(&tree, later).unwrap();
    assert_eq!(taken(&seen), vec![month_path(2026, 10)]);
    let december = files.iter().find(|file| file.month == DECEMBER).unwrap();
    assert_eq!(december.seals.len(), 35 * 24);
    assert!(
        files
            .iter()
            .all(|file| file.seals.iter().all(|seal| seal.end() > later))
    );
    charges_hold(&catalog, &[&files]);
    // A step of the clock back: the floor goes back, and each file is scanned again.
    files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(taken(&seen).len(), 3);
    assert_eq!(
        files
            .iter()
            .find(|file| file.month == DECEMBER)
            .unwrap()
            .seals
            .len(),
        1_080
    );
}

/// A daily lists frame is kept once for its day, in the file of the month of its day. One in
/// another file, or a second one of a day, makes its day not exact. Break: keep the daily lists
/// of each file.
#[test]
fn daily_lists_count_in_the_file_of_their_month() {
    let (_root, tree) = store();
    let lists = OwnedLists::default();
    let daily = |day: i64| {
        Body::DailyLists(Box::new(DailyLists {
            day,
            missing: 0,
            named: [0; 3],
            origin: Some(day),
            lists: lists.view(),
        }))
    };
    let other = DAY - 30 * DAY_MS;
    write(
        &tree,
        DECEMBER,
        &[daily(DAY), daily(other), sealed(seal(DAY, 7))],
    );
    let mut catalog = Catalog::new(400);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(files[0].daily.len(), 1);
    assert_eq!(files[0].daily[0].day(), DAY);
    assert!(!files[0].day_not_exact(DAY) && files[0].day_not_exact(other));
    assert!(!files[0].day_not_exact(other + DAY_MS));
    let (origins, more) = files[0].origins();
    assert_eq!(
        (origins.collect::<Vec<_>>(), more),
        (vec![DAY, other], false)
    );
}

/// The frames of `bodies` as the writer writes them, numbered from `first`.
fn frames(first: u32, bodies: &[Body<'_>]) -> Vec<Vec<u8>> {
    bodies
        .iter()
        .zip(first..)
        .map(|(body, number)| frame::write(number, body).unwrap())
        .collect()
}

/// `frame` with the byte before its end changed, so its CRC fails.
fn spoiled(mut frame: Vec<u8>) -> Vec<u8> {
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    frame
}

/// The summary of the only month file of a catalog of 400 days, at [`FLOOR`].
fn only(tree: &Tree) -> Arc<Summary> {
    let mut catalog = Catalog::new(400);
    let files = catalog.refresh(tree, FLOOR).unwrap();
    assert_eq!(files.len(), 1);
    Arc::clone(&files[0])
}

/// A torn tail refilled to the same length, with the frame before it unchanged, is read again:
/// the catalog holds only the valid frames of a torn file. The same for a file whose only frame is
/// torn. Break: cache the length of the file for a torn tail.
#[test]
fn a_torn_tail_refilled_to_the_same_length_is_read_again() {
    let (root, tree) = store();
    let path = path_of(root.path(), DECEMBER);
    let mut long = seal(DAY + HOUR_MS, 8);
    long.corrections = (1..40)
        .rev()
        .map(|at| Correction {
            hour: DAY - at * HOUR_MS,
            counters: Counters {
                queries: 1,
                ..Counters::default()
            },
            sampling: Sampling::default(),
        })
        .collect();
    let next = frame::write(1, &sealed(seal(DAY + HOUR_MS, 9))).unwrap();
    let cut = frame::write(1, &sealed(long)).unwrap();
    assert!(cut.len() > next.len());
    let first = frame::write(0, &sealed(seal(DAY, 7))).unwrap();
    for before in [first.clone(), Vec::new()] {
        std::fs::write(&path, [before.clone(), cut[..next.len()].to_vec()].concat()).unwrap();
        let mut catalog = Catalog::new(400);
        let torn = catalog.refresh(&tree, FLOOR).unwrap();
        assert!(torn[0].faults.torn);
        assert_eq!(torn[0].seals.len(), usize::from(!before.is_empty()));
        let next = match before.is_empty() {
            true => frame::write(0, &sealed(seal(DAY + HOUR_MS, 9))).unwrap(),
            false => next.clone(),
        };
        std::fs::write(&path, [before.clone(), next].concat()).unwrap();
        let whole = catalog.refresh(&tree, FLOOR).unwrap();
        assert!(!whole[0].faults.torn, "{:?}", whole[0].faults);
        assert_eq!(whole[0].seals.len(), 1 + usize::from(!before.is_empty()));
    }
}

/// A frame whose CRC fails in the middle of a file is damage, and the seals after it are kept.
/// Break: end the scan at the first damage.
#[test]
fn the_seals_after_a_damaged_frame_are_kept() {
    let (root, tree) = store();
    let mut bytes = frames(
        0,
        &[
            sealed(seal(DAY, 1)),
            sealed(seal(DAY + HOUR_MS, 2)),
            sealed(seal(DAY + 2 * HOUR_MS, 3)),
        ],
    );
    bytes[1] = spoiled(bytes[1].clone());
    std::fs::write(path_of(root.path(), DECEMBER), bytes.concat()).unwrap();
    let file = only(&tree);
    assert_eq!(
        hours(&[Arc::clone(&file)]),
        vec![vec![DAY, DAY + 2 * HOUR_MS]]
    );
    assert!(file.faults.damaged && !file.faults.torn && !file.faults.unknown);
}

/// Damage at the start of a file, then more than 32 MiB that hold no frame, then a seal: the
/// scan finds the seal through windows of the file. Break: give up on a long rest.
#[test]
fn a_long_rest_after_damage_is_searched_in_windows() {
    let (root, tree) = store();
    let mut bytes = spoiled(frame::write(0, &sealed(seal(DAY, 1))).unwrap());
    bytes.resize(bytes.len() + (33 << 20), 0xab);
    bytes.extend(frame::write(1, &sealed(seal(DAY + HOUR_MS, 2))).unwrap());
    std::fs::write(path_of(root.path(), DECEMBER), &bytes).unwrap();
    let file = only(&tree);
    assert_eq!(hours(&[Arc::clone(&file)]), vec![vec![DAY + HOUR_MS]]);
    assert!(file.faults.damaged && !file.faults.unknown);
}

/// `frame` with the unpacked length that its envelope states set to `len`, and its CRC written
/// again.
fn stating(mut frame: Vec<u8>, len: usize) -> Vec<u8> {
    frame[16..20].copy_from_slice(&(len as u32).to_le_bytes());
    let crc = frame::crc_for(&frame).unwrap();
    frame[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    frame
}

/// A seal whose CRC holds but whose envelope states more than `SEAL_UNPACKED_BYTES` unpacked is
/// damage, and is never unpacked: in place, and as a candidate after damage, where two of 5 MiB
/// cost the search nothing. The seals after them are kept. A seal whose body length
/// changed with no new CRC is damage too, and its length is not trusted: the 300 seals that it
/// claims to cover are kept. Break: pass over a frame past its bound by its stated length, with no
/// check of its CRC, or take a candidate past its unpacked bound.
#[test]
fn a_frame_past_its_bounds_is_never_trusted() {
    let (root, tree) = store();
    let path = path_of(root.path(), DECEMBER);
    let large =
        |number, stated| stating(frame::write(number, &sealed(seal(DAY, 1))).unwrap(), stated);
    let after = |number| frame::write(number, &sealed(seal(DAY + HOUR_MS, 2))).unwrap();
    for stated in [SEAL_UNPACKED_BYTES + 1, MAX_UNPACKED] {
        for start in [
            Vec::new(),
            spoiled(frame::write(0, &sealed(seal(DAY - HOUR_MS, 3))).unwrap()),
        ] {
            let bytes = [start, large(1, stated), large(2, stated), after(3)].concat();
            std::fs::write(&path, bytes).unwrap();
            let file = only(&tree);
            assert_eq!(hours(&[Arc::clone(&file)]), vec![vec![DAY + HOUR_MS]]);
            assert!(
                file.faults.damaged && !file.faults.unknown,
                "{:?}",
                file.faults
            );
        }
    }
    let mut bytes = frames(
        0,
        &[
            sealed(seal(DAY - 400 * HOUR_MS, 1)),
            sealed(seal(DAY - 399 * HOUR_MS, 2)),
        ],
    );
    bytes[1][12..16].copy_from_slice(&45_000u32.to_le_bytes());
    let later: Vec<Body<'static>> = (0..300)
        .map(|at| sealed(seal(DAY - 398 * HOUR_MS + at * HOUR_MS, 3 + at as u32)))
        .collect();
    bytes.extend(frames(2, &later));
    assert!(bytes.concat().len() > 45_000);
    std::fs::write(&path, bytes.concat()).unwrap();
    let file = only(&tree);
    assert_eq!(file.seals.len(), 301);
    assert!(file.faults.damaged && !file.faults.torn);
}

/// A seal whose CRC holds but that states too much unpacked is passed over whole, by its checked
/// length, in place and as the frame that a search after damage finds: a frame within its body
/// is not read. Break: check only its packed length, or refuse such a candidate with no check of
/// its CRC, so that the search finds the frame within.
#[test]
fn a_frame_past_its_unpacked_bound_is_passed_over_whole() {
    let (root, tree) = store();
    let inner = frame::write(2, &sealed(seal(DAY - HOUR_MS, 4))).unwrap();
    let mut outer = frame::write(1, &sealed(seal(DAY, 1))).unwrap();
    let body = u32::from_le_bytes(outer[12..16].try_into().unwrap()) as usize;
    outer.truncate(outer.len() - body);
    outer.extend_from_slice(&inner);
    outer[12..16].copy_from_slice(&(inner.len() as u32).to_le_bytes());
    let outer = stating(outer, SEAL_UNPACKED_BYTES + 1);
    let after = frame::write(3, &sealed(seal(DAY + HOUR_MS, 2))).unwrap();
    for start in [
        Vec::new(),
        spoiled(frame::write(0, &sealed(seal(DAY - 2 * HOUR_MS, 3))).unwrap()),
    ] {
        let bytes = [start, outer.clone(), after.clone()].concat();
        std::fs::write(path_of(root.path(), DECEMBER), bytes).unwrap();
        let file = only(&tree);
        assert_eq!(hours(&[Arc::clone(&file)]), vec![vec![DAY + HOUR_MS]]);
        assert!(file.faults.damaged && !file.faults.torn);
    }
}

/// `frame` with the version `version`, and its CRC written again where `fixed`.
fn versioned(mut frame: Vec<u8>, version: u16, fixed: bool) -> Vec<u8> {
    frame[6..8].copy_from_slice(&version.to_le_bytes());
    if fixed {
        let crc = frame::crc_for(&frame).unwrap();
        frame[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    }
    frame
}

/// A frame of a later version ends the scan only where its CRC holds. A version changed with no
/// new CRC, and a version before this one, are damage, and the seals after them are kept, in
/// place and as the magic of a frame that a search after damage finds. Break: take any other
/// version, or a frame of a later version with no check of its CRC, as later.
#[test]
fn a_later_version_needs_its_crc() {
    let (root, tree) = store();
    let path = path_of(root.path(), DECEMBER);
    let four = || {
        frames(
            0,
            &[
                sealed(seal(DAY - 2 * HOUR_MS, 1)),
                sealed(seal(DAY - HOUR_MS, 2)),
                sealed(seal(DAY, 3)),
                sealed(seal(DAY + HOUR_MS, 4)),
            ],
        )
    };
    let scanned = |bytes: Vec<Vec<u8>>| {
        std::fs::write(&path, bytes.concat()).unwrap();
        let file = only(&tree);
        (hours(&[Arc::clone(&file)]).remove(0), file.faults)
    };
    for (version, fixed) in [(2, false), (0, true), (0, false)] {
        let mut bytes = four();
        bytes[1] = versioned(bytes[1].clone(), version, fixed);
        let (hours, faults) = scanned(bytes);
        assert_eq!(hours, vec![DAY - 2 * HOUR_MS, DAY, DAY + HOUR_MS]);
        assert!(
            faults.damaged && !faults.later,
            "{version} {fixed}: {faults:?}"
        );
        let mut bytes = four();
        bytes[0] = spoiled(bytes[0].clone());
        bytes[1] = versioned(bytes[1].clone(), version, fixed);
        let (hours, faults) = scanned(bytes);
        assert_eq!(hours, vec![DAY, DAY + HOUR_MS]);
        assert!(
            faults.damaged && !faults.later,
            "{version} {fixed}: {faults:?}"
        );
    }
    let mut bytes = four();
    bytes[1] = versioned(bytes[1].clone(), 2, true);
    let (hours, faults) = scanned(bytes.clone());
    assert_eq!(hours, vec![DAY - 2 * HOUR_MS]);
    assert!(faults.later && !faults.damaged, "{faults:?}");
    bytes[0] = spoiled(bytes[0].clone());
    let (hours, faults) = scanned(bytes);
    assert!(hours.is_empty());
    assert!(faults.later && faults.damaged, "{faults:?}");
}

/// Marks, each followed by the head of a seal that claims 1 MiB and whose CRC fails: each check
/// of a CRC costs the work its length, so the scan ends with the rest not known, and a file of
/// about 1 MiB is never read 40 times. Break: check the CRC of a frame past its bounds with no
/// cost.
#[test]
fn the_checks_of_a_crc_take_from_the_work() {
    let (root, tree) = store();
    let mut head = frame::write(1, &sealed(seal(DAY, 1))).unwrap()[..32].to_vec();
    head[12..16].copy_from_slice(&(1u32 << 20).to_le_bytes());
    let mut bytes = Vec::new();
    for at in 0..40u32 {
        bytes.extend(frame::write(2 * at, &Body::Mark(Mark::Day(DAY))).unwrap());
        head[28..32].copy_from_slice(&(2 * at + 1).to_le_bytes());
        bytes.extend_from_slice(&head);
    }
    bytes.resize(bytes.len() + (1 << 20) + MAX_HEADER, 0);
    std::fs::write(path_of(root.path(), DECEMBER), &bytes).unwrap();
    let file = only(&tree);
    assert!(
        file.faults.unknown && !file.faults.torn,
        "{:?}",
        file.faults
    );
}

/// Damage with no intact frame after it is a torn tail, as the start reads it, and the file holds
/// only its valid frames. Break: take it as damage.
#[test]
fn damage_with_nothing_after_it_is_a_torn_tail() {
    let (root, tree) = store();
    let mut bytes = frame::write(0, &sealed(seal(DAY, 1))).unwrap();
    let valid = bytes.len() as u64;
    bytes.resize(bytes.len() + 5_000, 0x5a);
    std::fs::write(path_of(root.path(), DECEMBER), &bytes).unwrap();
    let file = only(&tree);
    assert!(file.faults.torn && !file.faults.damaged);
    assert_eq!(file.seals.len(), 1);
    assert_eq!(file.len, valid);
}

/// A file of many frames that claim 100 KiB each and do not read uses up the work of the search,
/// and what follows is not known. Break: search with no bound of work.
#[test]
fn a_search_past_its_work_leaves_the_rest_unknown() {
    let (root, tree) = store();
    let lists = OwnedLists::default();
    let daily = Body::DailyLists(Box::new(DailyLists {
        day: DAY,
        missing: 0,
        named: [0; 3],
        origin: None,
        lists: lists.view(),
    }));
    let mut head = frame::write(0, &daily).unwrap()[..32].to_vec();
    head[12..16].copy_from_slice(&100_000u32.to_le_bytes());
    let bytes: Vec<u8> = head.iter().copied().cycle().take(32 * 8_000).collect();
    std::fs::write(path_of(root.path(), DECEMBER), &bytes).unwrap();
    let file = only(&tree);
    assert!(file.faults.unknown, "{:?}", file.faults);
    assert!(file.day_not_exact(DAY));
}

/// `count` distinct seals of the day that starts at `day`, from frame `from` on.
fn day_of_seals(day: i64, count: u32, from: u32) -> Vec<Body<'static>> {
    (0..count)
        .map(|at| sealed(seal(day + i64::from(at % 24) * HOUR_MS, from + at)))
        .collect()
}

/// A file scanned again takes its seals out of the counts first, but not those that another file
/// holds too: a full day stays full, and the seal of a third file is refused. Break: take a seal
/// out of the counts whatever other file holds it, or not at all.
#[test]
fn a_file_scanned_again_keeps_the_counts_of_its_day() {
    let (_root, tree) = store();
    let day = DAY - 5 * DAY_MS;
    write(&tree, DECEMBER, &day_of_seals(day, 33, 0));
    let mut catalog = Catalog::new(400);
    catalog.refresh(&tree, FLOOR).unwrap();
    write(&tree, DECEMBER, &[sealed(seal(DAY, 500))]);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(files[0].seals.len(), 34);
    assert!(files[0].refused.is_empty());
    // A copy of the day in a second file, the first file scanned again, then a new key of the day.
    write(&tree, NOVEMBER, &day_of_seals(day, 33, 0));
    catalog.refresh(&tree, FLOOR).unwrap();
    write(&tree, DECEMBER, &[sealed(seal(DAY + HOUR_MS, 501))]);
    catalog.refresh(&tree, FLOOR).unwrap();
    write(&tree, OCTOBER, &[sealed(seal(day, 900))]);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    let october = files.iter().find(|file| file.month == OCTOBER).unwrap();
    assert!(october.seals.is_empty() && october.refused == vec![day]);
    assert_eq!(
        files
            .iter()
            .find(|file| file.month == DECEMBER)
            .unwrap()
            .seals
            .len(),
        35
    );
}

/// A seal refused by the count of its day comes back when the count falls: after the file that
/// filled the day is written again with fewer seals of the day, and after it goes. Break: keep the
/// summary of a file that left out a seal, or forget the files that went after the others.
#[test]
fn a_refused_seal_comes_back_when_its_day_has_room() {
    let (root, tree) = store();
    let day = DAY - 5 * DAY_MS;
    write(&tree, NOVEMBER, &day_of_seals(day, 33, 0));
    write(&tree, DECEMBER, &[sealed(seal(day, 900))]);
    let mut catalog = Catalog::new(400);
    let seen = scans(&mut catalog);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert!(files[1].seals.is_empty() && files[1].refused == vec![day]);
    taken(&seen);
    // The file that filled the day is written again with fewer of its seals.
    let november = path_of(root.path(), NOVEMBER);
    std::fs::write(&november, frames(0, &day_of_seals(day, 20, 0)).concat()).unwrap();
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(
        taken(&seen),
        vec![month_path(2026, 11), month_path(2026, 12)]
    );
    assert!(files[1].seals.len() == 1 && files[1].refused.is_empty());
    // It fills the day again, so it leaves out a seal itself. Then the other file goes.
    std::fs::write(&november, frames(0, &day_of_seals(day, 33, 0)).concat()).unwrap();
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!((files[0].seals.len(), files[1].seals.len()), (32, 1));
    std::fs::remove_file(path_of(root.path(), DECEMBER)).unwrap();
    taken(&seen);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].seals.len() == 33 && files[0].refused.is_empty());
    assert_eq!(taken(&seen), vec![month_path(2026, 11)]);
    // A file refused again, written again in the refresh in which the full file goes, is
    // scanned once: the counts of the file that went leave first.
    write(&tree, DECEMBER, &[sealed(seal(day, 900))]);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert_eq!(files[1].refused, vec![day]);
    std::fs::remove_file(&november).unwrap();
    let both = [sealed(seal(day, 900)), sealed(seal(day + HOUR_MS, 901))];
    std::fs::write(path_of(root.path(), DECEMBER), frames(0, &both).concat()).unwrap();
    taken(&seen);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    assert!(files.len() == 1 && files[0].seals.len() == 2 && files[0].refused.is_empty());
    assert_eq!(taken(&seen), vec![month_path(2026, 12)]);
}

/// A seal past the window of the stats is not kept, and its file is scanned again once the window
/// reaches it. Break: keep the summary of such a file when the floor moves on.
#[test]
fn a_seal_past_the_window_is_read_once_the_window_reaches_it() {
    let (_root, tree) = store();
    let floor = DAY - 10 * DAY_MS;
    write(
        &tree,
        DECEMBER,
        &[sealed(seal(DAY, 1)), sealed(seal(DAY + 5 * DAY_MS, 2))],
    );
    let mut catalog = Catalog::new(10);
    let seen = scans(&mut catalog);
    let files = catalog.refresh(&tree, floor).unwrap();
    assert_eq!(hours(&files), vec![vec![DAY]]);
    assert!(files[0].refused.is_empty());
    taken(&seen);
    let files = catalog.refresh(&tree, floor + 3 * DAY_MS).unwrap();
    assert_eq!(taken(&seen).len(), 1);
    assert_eq!(hours(&files), vec![vec![DAY, DAY + 5 * DAY_MS]]);
}

/// A file of a thousand seals past the window keeps none of them as it scans, so a small limit
/// holds it. Break: keep the seals past the window until the counts refuse them.
#[test]
fn seals_past_the_window_take_no_room() {
    let (_root, tree) = store();
    let mut bodies = hours_from(DAY + 5 * DAY_MS, 42);
    bodies.push(sealed(seal(DAY, 5_000)));
    write(&tree, DECEMBER, &bodies);
    let mut catalog = Catalog::new(10);
    catalog.limit = 8 << 10;
    let files = catalog.refresh(&tree, DAY - 10 * DAY_MS).unwrap();
    assert_eq!(hours(&files), vec![vec![DAY]]);
    assert!(files[0].refused.is_empty());
}

/// A search costs the work each window that it reads, and the head at each magic that it finds:
/// marks each followed by a byte of damage, so each search reads a whole window to find the next
/// mark, and damage followed by 2 MiB of the magic alone. Each scan ends with the rest not
/// known. Break: read a window, or the head at a magic, with no cost.
#[test]
fn the_windows_and_the_heads_of_a_search_take_from_the_work() {
    let (root, tree) = store();
    let path = path_of(root.path(), DECEMBER);
    let mut bytes = Vec::new();
    for at in 0..2_000u32 {
        bytes.extend(frame::write(at, &Body::Mark(Mark::Day(DAY))).unwrap());
        bytes.push(0);
    }
    std::fs::write(&path, &bytes).unwrap();
    let file = only(&tree);
    assert!(
        file.faults.unknown && !file.faults.torn,
        "{:?}",
        file.faults
    );
    let magic = frame::write(0, &Body::Mark(Mark::Day(DAY))).unwrap()[..4].to_vec();
    let mut bytes = spoiled(frame::write(0, &sealed(seal(DAY, 1))).unwrap());
    bytes.extend(magic.iter().copied().cycle().take(2 << 20));
    std::fs::write(&path, &bytes).unwrap();
    let file = only(&tree);
    assert!(
        file.faults.unknown && !file.faults.torn,
        "{:?}",
        file.faults
    );
}

/// A scan of the largest window, of 3,650 days and three more, with a seal of each day, a full
/// day and a seal written twice: the index of the scan holds a place and a count for each day
/// and no key, and the summary keeps no charge of it after the scan. Break: keep the keys of each
/// day in the scan.
#[test]
fn a_scan_of_the_largest_window_keeps_a_small_index() {
    let (_root, tree) = store();
    let floor = DAY - 3_650 * DAY_MS;
    let mut bodies: Vec<Body<'static>> = (0..3_653)
        .map(|day| sealed(seal(floor + day * DAY_MS + HOUR_MS, day as u32)))
        .collect();
    bodies.extend(day_of_seals(DAY, 40, 10_000));
    bodies.push(sealed(seal(floor + HOUR_MS, 0)));
    write(&tree, DECEMBER, &bodies);
    let mut catalog = Catalog::new(3_650);
    let files = catalog.refresh(&tree, floor).unwrap();
    assert_eq!(files[0].seals.len(), 3_653 + 32);
    assert_eq!(files[0].refused, vec![DAY]);
    assert_eq!(catalog.index_bytes, 3_653 * (size_of::<u32>() + 1));
    assert_eq!(files[0].charge.bytes(), files[0].bytes());
}

/// A seal written again behind other seals of its day is kept once: the scan walks every seal of
/// the day, not only the last one. Break: compare a seal with the last of its day alone.
#[test]
fn a_seal_written_again_behind_its_day_is_kept_once() {
    let (_root, tree) = store();
    let day = DAY - 5 * DAY_MS;
    let mut bodies = day_of_seals(day, 6, 0);
    bodies.push(sealed(seal(day, 0)));
    write(&tree, DECEMBER, &bodies);
    let file = only(&tree);
    assert_eq!(file.seals.len(), 6);
    assert!(file.refused.is_empty());
}

/// The list before each seal of the index is charged during the scan: 4,096 seals settle at the
/// same bytes as their peak without it, and a limit between those bytes and the peak with it is
/// busy. Break: push onto that list with no charge.
#[test]
fn the_index_of_a_scan_is_charged_while_it_scans() {
    let (_root, tree) = store();
    let first = DAY - 180 * DAY_MS;
    let bodies: Vec<Body<'static>> = (0..4_096)
        .map(|at| sealed(seal(first + i64::from(at) * HOUR_MS, at)))
        .collect();
    write(&tree, DECEMBER, &bodies);
    let mut catalog = Catalog::new(400);
    let files = catalog.refresh(&tree, FLOOR).unwrap();
    let settled = files[0].bytes();
    assert_eq!(files[0].seals.len(), 4_096);
    drop(files);
    let mut catalog = Catalog::new(400);
    catalog.limit = settled + (8 << 10);
    assert!(matches!(
        catalog.refresh(&tree, FLOOR),
        Err(StatsError::Busy)
    ));
    let mut catalog = Catalog::new(400);
    catalog.limit = settled + 4_096 * size_of::<u32>();
    assert_eq!(catalog.refresh(&tree, FLOOR).unwrap()[0].seals.len(), 4_096);
}

/// A frame past its bounds whose CRC holds moves the numbers on only where its number is later:
/// after frame 5, an oversize frame 2 leaves a seal 4 refused in place, and after frame 1, an
/// oversize frame 2 is the last frame of the summary. Break: move the number always, or never.
#[test]
fn a_frame_passed_over_moves_the_numbers_only_on() {
    let (root, tree) = store();
    let path = path_of(root.path(), DECEMBER);
    let oversize = |number| {
        stating(
            frame::write(number, &sealed(seal(DAY, 9))).unwrap(),
            SEAL_UNPACKED_BYTES + 1,
        )
    };
    let five = frame::write(5, &sealed(seal(DAY - HOUR_MS, 1))).unwrap();
    let four = frame::write(4, &sealed(seal(DAY + HOUR_MS, 3))).unwrap();
    std::fs::write(&path, [five, oversize(2), four].concat()).unwrap();
    let file = only(&tree);
    assert_eq!(hours(&[Arc::clone(&file)]), vec![vec![DAY - HOUR_MS]]);
    assert!(file.faults.damaged);
    let one = frame::write(1, &sealed(seal(DAY - HOUR_MS, 1))).unwrap();
    let at = one.len() as u64;
    std::fs::write(&path, [one, oversize(2)].concat()).unwrap();
    let file = only(&tree);
    assert_eq!(file.last.map(|(place, _)| place), Some(at));
    assert!(file.faults.damaged && !file.faults.torn);
}

/// A foreign file of a thousand seals of one day keeps 33 as it scans, so its charge stays small
/// and a small limit holds it, and a seal written 500 times is kept once. A floor within a day is
/// taken to the start of its day. Break: keep each seal of a scan until the counts of the catalog.
#[test]
fn a_scan_keeps_at_most_the_count_of_a_day() {
    let (_root, tree) = store();
    let day = DAY - 5 * DAY_MS;
    let mut bodies = day_of_seals(day, 1_000, 0);
    bodies.extend((0..500).map(|_| sealed(seal(DAY, 5_000))));
    bodies.push(sealed(seal(FLOOR + HOUR_MS, 6_000)));
    write(&tree, DECEMBER, &bodies);
    let mut catalog = Catalog::new(400);
    catalog.limit = 8 << 10;
    let files = catalog.refresh(&tree, FLOOR + 5 * HOUR_MS).unwrap();
    assert_eq!(files[0].seals.len(), 35);
    assert_eq!(files[0].refused, vec![day]);
    assert!(files[0].charge.bytes() <= 8 << 10);
    assert!(
        files[0]
            .seals
            .iter()
            .any(|seal| seal.hour() == FLOOR + HOUR_MS)
    );
}

/// A torn last seal of the month file of the clock, as a write still under way leaves it: a
/// refresh lists no damage. Break: keep the range of a torn tail.
#[test]
fn a_refresh_lists_no_torn_tail_as_damage() {
    let (root, tree) = store();
    write(
        &tree,
        DECEMBER,
        &[sealed(seal(DAY, 7)), sealed(seal(DAY + HOUR_MS, 8))],
    );
    let path = path_of(root.path(), DECEMBER);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    let sink = Arc::new(crate::segment::Damaged::new());
    let mut catalog = Catalog::new_into(400, Arc::clone(&sink));
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![DAY]]
    );
    assert_eq!(sink.listed(), []);
}

/// A seal that does not read between two that do: a refresh lists it. Then the same file, and a
/// write during the scan that makes it whole and appends a seal: the scan that read the damage
/// is not of a file that held still, and the scan again reads none, so nothing is listed. Break:
/// list the damage of a scan before the check that its file held still.
#[test]
fn only_a_scan_of_a_file_that_held_still_lists_its_damage() {
    let (root, tree) = store();
    write(&tree, DECEMBER, &[sealed(seal(DAY, 7))]);
    let path = path_of(root.path(), DECEMBER);
    let at = std::fs::metadata(&path).unwrap().len() as usize;
    write(
        &tree,
        DECEMBER,
        &[
            sealed(seal(DAY + HOUR_MS, 8)),
            sealed(seal(DAY + 2 * HOUR_MS, 9)),
        ],
    );
    let three = std::fs::read(&path).unwrap();
    write(&tree, DECEMBER, &[sealed(seal(DAY + 3 * HOUR_MS, 10))]);
    let four = std::fs::read(&path).unwrap();
    let mut damaged = three.clone();
    for byte in &mut damaged[at + frame::HEADER_BYTES + 2..at + frame::HEADER_BYTES + 6] {
        *byte ^= 0x5a;
    }
    // The control: a file that holds still.
    std::fs::write(&path, &damaged).unwrap();
    let sink = Arc::new(crate::segment::Damaged::new());
    let mut catalog = Catalog::new_into(400, Arc::clone(&sink));
    catalog.refresh(&tree, FLOOR).unwrap();
    let listed = sink.listed();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(matches!(
        listed[0].evidence,
        crate::segment::Evidence::MonthFrame { from, .. } if from == at as u64
    ));
    // A write during the scan.
    std::fs::write(&path, &damaged).unwrap();
    let sink = Arc::new(crate::segment::Damaged::new());
    let mut catalog = Catalog::new_into(400, Arc::clone(&sink));
    let mut once = true;
    let into = path.clone();
    catalog.between = Some(Box::new(move |_: &str| {
        if std::mem::take(&mut once) {
            std::fs::write(&into, &four).unwrap();
        }
    }));
    assert_eq!(
        hours(&catalog.refresh(&tree, FLOOR).unwrap()),
        vec![vec![
            DAY,
            DAY + HOUR_MS,
            DAY + 2 * HOUR_MS,
            DAY + 3 * HOUR_MS
        ]]
    );
    assert_eq!(sink.listed(), []);
}
