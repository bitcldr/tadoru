//! The account of the month files in memory mode: its figures in whole pages, the hold of a purge,
//! each check at its limit and one page past it, and the measure, which counts each file once and
//! a charge only while its `.new` is listed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;

use rustix::io::Errno;

use super::count::Counting;
use super::hour::OPEN_HOUR;
use super::month::MonthError;
use super::room::{
    MARK_BYTES, Measure, MonthRoom, RESERVE_FLOOR, SEAL_BYTES, mark_days, mark_months, window_seals,
};
use super::{DAY_MS, HOUR_MS};
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::frame::{self, Body, Mark};
use crate::keep_out::{Hold, KeepBackupsOut};

const MIB: u64 = 1 << 20;
const PAGE: u64 = 4096;
const NOVEMBER: &str = "rollups/2026-11.rollup";
const DECEMBER: &str = "rollups/2026-12.rollup";
const DECEMBER_NEW: &str = "rollups/2026-12.rollup.new";

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// The room of the least memory mode, a half of 64 MiB, in pages of 4 KiB.
fn least() -> MonthRoom {
    MonthRoom::new(64 * MIB, PAGE)
}

/// A measure of `used` octets with the `.new` of December adding `standing`.
fn measured(used: u64, standing: u64) -> Measure {
    Measure {
        used,
        files: BTreeMap::new(),
        news: BTreeMap::from([(DECEMBER_NEW.to_owned(), standing)]),
    }
}

/// A scratch directory on `/dev/shm` where that is a tmpfs, as the account runs on a tmpfs, else in
/// the temporary directory. A tmpfs gives each new file a new inode number, so a test that runs
/// beside these cannot take the inode of a file that a check here still finds held.
fn scratch() -> tempfile::TempDir {
    match fresh_inodes() {
        true => tempfile::tempdir_in("/dev/shm").unwrap(),
        false => tempfile::tempdir().unwrap(),
    }
}

/// U after the last reader of a retired file of `blocks` octets went: `expected` on a tmpfs. On
/// another file system a test beside this one can take the freed inode and hold it, so U can also
/// read the blocks of the file more: the safe side.
fn gone_reader(used: u64, expected: u64, blocks: u64) {
    match fresh_inodes() {
        true => assert_eq!(used, expected),
        false => assert!(used == expected || used == expected + blocks, "{used}"),
    }
}

fn fresh_inodes() -> bool {
    rustix::fs::statfs(Path::new("/dev/shm"))
        .is_ok_and(|stat| stat.f_type as u64 & 0xffff_ffff == 0x0102_1994)
}

/// A tree with the month files of November and December, of `november` and `december` octets,
/// written out so their blocks are taken.
fn store(november: usize, december: usize) -> (tempfile::TempDir, Arc<Recorder>, Tree) {
    let root = scratch();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders("rollups").unwrap();
    write(&tree, NOVEMBER, november);
    write(&tree, DECEMBER, december);
    (root, recorder, tree)
}

fn write(tree: &Tree, path: &str, bytes: usize) {
    let file = tree.path().join(path);
    std::fs::write(&file, vec![7_u8; bytes]).unwrap();
    std::fs::File::open(&file).unwrap().sync_all().unwrap();
}

/// The octets that the blocks of the file at `path` of `tree` take.
fn blocks(tree: &Tree, path: &str) -> u64 {
    std::fs::metadata(tree.path().join(path)).unwrap().blocks() * 512
}

fn reader(tree: &Tree, path: &str) -> std::fs::File {
    std::fs::File::open(tree.path().join(path)).unwrap()
}

fn listed(tree: &Tree, path: &str) -> bool {
    Path::new(&tree.path().join(path)).exists()
}

/// Each figure is in whole pages: m is a page, W is ten, the charge of a rewrite rounds up and
/// adds a page, R takes the floor of 8 MiB or the largest charge and adds a page for each file,
/// and g counts only the pages that an append adds. The copy of the bound of a seal is the bound
/// of the catalog. Break: `rc` without its page, R without a page for each file, g in octets, or
/// a copy of the bound of a seal under the catalog.
#[test]
fn the_figures_of_the_account_are_whole_pages() {
    assert_eq!(SEAL_BYTES, crate::stats::SEAL_READ_BYTES as u64);
    let room = least();
    assert_eq!(room.half(), 64 * MIB);
    assert_eq!(
        (room.up(0), room.up(1), room.up(4096), room.up(4097)),
        (0, 4096, 4096, 8192)
    );
    assert_eq!((room.mark(), room.seal()), (4096, 40_960));
    assert_eq!(room.rewrite_charge(10_000), 16_384);
    assert_eq!(room.rewrite_charge(0), 8192);
    assert_eq!(room.reserve(&[], false), 0);
    assert_eq!(room.reserve(&[], true), 8_388_608);
    assert_eq!(room.reserve(&[10_000], false), 20_480);
    assert_eq!(room.reserve(&[10_000], true), 8_392_704);
    assert_eq!(room.reserve(&[10_000, 9_000_000], true), 9_015_296);
    assert_eq!(room.growth(4000, 200, 4096), 4096);
    assert_eq!(room.growth(4000, 96, 4096), 0);
    assert_eq!(room.growth(0, 40_000, 0), 40_960);
    assert_eq!(RESERVE_FLOOR, 8 * MIB);
    assert_eq!(MonthRoom::new(MIB, 0).up(3), 3, "a page of 0 counts octets");
}

/// K counts two closes in each flush of the drain of step 3, three new seals each, the three of
/// the close at the end of the window, the early seal, and the seal that waits: 389 seals of ten
/// pages. It adds a page for each of the 417 days and 16 months of marks: the 409 days of the
/// stats, the one day that the open hour can move on in a try, and the 7 later days. At 408 days of the
/// stats that is 17,707,008 octets, about 16.9 MiB. Break: one close in each flush, or D without
/// the later days.
#[test]
fn the_hold_of_a_purge_counts_two_closes_in_each_flush() {
    assert_eq!(window_seals(64), 388);
    assert_eq!(window_seals(0), 4);
    assert_eq!((mark_days(408), mark_months(417)), (417, 16));
    let room = least();
    assert_eq!(room.hold(64, 408), 17_707_008);
    assert_eq!(room.hold(64, 408), 389 * 40_960 + 433 * 4096);
    assert_eq!(room.hold(64, 0), 389 * 40_960 + 11 * 4096);
    assert_eq!(
        MonthRoom::new(64 * MIB, 1024).hold(64, 30),
        389 * 40_960 + 42 * 1024
    );
}

/// The marks of one try of the window take the days of the mark range of each of its closes, and
/// the open hour moves on by `TRY_DAYS` at most in a try. Across midnight, from 22:00 to 02:00,
/// the open hour moves one day on, and the union of the ranges is D, 417 days at 408 days of the
/// stats. Any 417 days in a row touch 16 months at most, for each first day of four years. Break:
/// D of the range of one close, with no day for the move of the open hour.
#[test]
fn the_marks_of_a_try_across_midnight_fit_d() {
    let midnight = super::month::month_days(2026, 12).0 + 5 * DAY_MS;
    let mut days = std::collections::BTreeSet::new();
    for hour in -2..3 {
        let counting = Counting::new(midnight + hour * HOUR_MS, OPEN_HOUR, 408);
        let (first, last) = counting.mark_range();
        assert_eq!((last - first) / DAY_MS, 408 + 7);
        days.extend((0..=(last - first) / DAY_MS).map(|n| first + n * DAY_MS));
    }
    assert_eq!(u64::try_from(days.len()).unwrap(), mark_days(408));
    let from = super::month::month_days(2024, 1).0;
    for start in 0..4 * 366 {
        let months: std::collections::BTreeSet<(i32, u8)> = (0..417)
            .map(|n| super::month::month_of(from + (start + n) * DAY_MS))
            .collect();
        assert!(
            u64::try_from(months.len()).unwrap() <= mark_months(417),
            "{start}"
        );
    }
}

/// Each check passes at its limit and refuses one page past it, with the octets past the half.
/// The rewrite check takes off what the `.new` of its file adds now. The old target adds a mark.
/// Break: refuse at the limit, or no take-off of the `.new`.
#[test]
fn each_check_fits_at_its_limit_and_refuses_one_page_past_it() {
    let room = least();
    let half = 64 * MIB;
    let refused = |result: Result<(), MonthError>| match result {
        Err(MonthError::NoRoom { path, need, half }) => Some((path, need, half)),
        Ok(()) => None,
        Err(other) => panic!("{other}"),
    };
    let at = measured(half - 3 * 4096 - 20_480 - 8 * MIB, 0);
    assert_eq!(
        refused(room.append_fits(DECEMBER, &at, 4096, 8 * MIB, 2 * 4096 + 20_480)),
        None
    );
    assert_eq!(
        refused(room.append_fits(DECEMBER, &at, 8192, 8 * MIB, 2 * 4096 + 20_480)),
        Some((DECEMBER.to_owned(), 4096, half))
    );

    let with_new = measured(half, 20_480);
    assert_eq!(
        refused(room.rewrite_fits(DECEMBER, &with_new, 20_480)),
        None
    );
    assert_eq!(
        refused(room.rewrite_fits(DECEMBER, &with_new, 24_576)),
        Some((DECEMBER.to_owned(), 4096, half))
    );
    assert_eq!(
        refused(room.rewrite_fits(NOVEMBER, &with_new, 4096)),
        Some((NOVEMBER.to_owned(), 4096, half)),
        "the .new of another file stays"
    );

    let old = measured(half - 4096 - 20_480, 0);
    assert_eq!(refused(room.old_target_fits(NOVEMBER, &old, 20_480)), None);
    assert_eq!(
        refused(room.old_target_fits(NOVEMBER, &old, 24_576)),
        Some((NOVEMBER.to_owned(), 4096, half))
    );

    let hold = room.hold(64, 408);
    let reserve = 8 * MIB + 3 * 4096;
    assert!(room.admits(half - 2 * hold - reserve, 2, hold, reserve));
    assert!(!room.admits(half - 2 * hold - reserve + 4096, 2, hold, reserve));
    assert!(
        !room.admits(half - hold - reserve, 2, hold, reserve),
        "two holds"
    );
}

/// Every mark fits the bound of a mark that a read takes, at its largest number and fields, and
/// the copy of that bound is 1 KiB. Break: a bound of the copy under the largest mark.
#[test]
fn every_mark_fits_its_bound() {
    assert_eq!(MARK_BYTES, 1 << 10);
    for mark in [
        Mark::Day(DAY_MS * (i64::MIN / DAY_MS)),
        Mark::Day(DAY_MS * (i64::MAX / DAY_MS)),
        Mark::Month {
            year: i32::MIN,
            month: 12,
        },
    ] {
        let len = frame::write(u32::MAX, &Body::Mark(mark)).unwrap().len();
        assert!(u64::try_from(len).unwrap() <= MARK_BYTES, "{len}");
        assert!(len > 8, "{len}");
    }
}

/// A reader holds November, and its unlink fails: November is listed and retired, and counts
/// once. The unlink that then passes leaves its blocks counted while the reader holds it. The
/// reader of December holds the old file, and the rename of the rewrite fails: December counts
/// once, and its `.new` counts its charge. Once the rename passes, the old December counts while
/// its reader holds it, and the charge ends with the `.new`. Each figure is the sum of the blocks
/// of the inodes. Break: sum the listing and the retired files with no check of the listing, or
/// drop a retired file that a reader holds.
#[test]
fn a_failed_unlink_and_a_failed_rename_with_a_reader_count_once() {
    let (_root, recorder, tree) = store(8192, 4096);
    let out = tree.backups_out().unwrap().unwrap();
    let room = least();
    let (november, december) = (blocks(&tree, NOVEMBER), blocks(&tree, DECEMBER));
    assert!(november > 0 && december > 0);
    assert_eq!(room.measure(&tree).unwrap().used, november + december);

    let held_november = reader(&tree, NOVEMBER);
    room.retire(&tree, NOVEMBER).unwrap();
    recorder.fail(Step::Unlink, "telemetry/rollups/2026-11.rollup", Errno::IO);
    assert!(tree.remove(&out, NOVEMBER).is_err());
    assert!(listed(&tree, NOVEMBER));
    assert_eq!(room.measure(&tree).unwrap().used, november + december);
    room.retire(&tree, NOVEMBER).unwrap();
    tree.remove(&out, NOVEMBER).unwrap();
    assert!(!listed(&tree, NOVEMBER));
    assert_eq!(room.measure(&tree).unwrap().used, november + december);

    let held_december = reader(&tree, DECEMBER);
    let charge = room.rewrite_charge(12_288);
    assert_eq!(charge, 20_480);
    room.retire(&tree, DECEMBER).unwrap();
    room.charge(DECEMBER, charge);
    let mut rewrite = tree.rewrite(DECEMBER).unwrap();
    rewrite.write(&[9; 12_288]).unwrap();
    recorder.fail(
        Step::Rename,
        "telemetry/rollups/2026-12.rollup.new",
        Errno::IO,
    );
    assert!(rewrite.finish(&out).is_err());
    assert!(listed(&tree, DECEMBER_NEW));
    let measure = room.measure(&tree).unwrap();
    assert_eq!(measure.used, november + december + charge);
    assert_eq!(
        measure.news,
        BTreeMap::from([(DECEMBER_NEW.to_owned(), charge)])
    );
    drop(held_november);
    gone_reader(
        room.measure(&tree).unwrap().used,
        december + charge,
        november,
    );

    room.retire(&tree, DECEMBER).unwrap();
    room.charge(DECEMBER, charge);
    let mut rewrite = tree.rewrite(DECEMBER).unwrap();
    rewrite.write(&[9; 12_288]).unwrap();
    rewrite.finish(&out).unwrap();
    assert!(!listed(&tree, DECEMBER_NEW));
    let written = blocks(&tree, DECEMBER);
    let measure = room.measure(&tree).unwrap();
    assert_eq!(measure.used, written + december);
    assert!(measure.news.is_empty());
    assert_eq!(measure.files.len(), 1);
    drop(held_december);
    gone_reader(room.measure(&tree).unwrap().used, written, december);
}

/// A charge counts only while its `.new` is listed, for the part that the blocks of that file do
/// not cover. A charge whose name is not listed adds nothing and leaves the book, so a `.new` that
/// comes later counts its blocks alone. Break: keep the charge after its name is gone.
#[test]
fn a_charge_stands_only_while_its_new_is_listed() {
    let (_root, _recorder, tree) = store(4096, 4096);
    let room = least();
    let files = blocks(&tree, NOVEMBER) + blocks(&tree, DECEMBER);
    room.charge(DECEMBER, 20_480);
    let measure = room.measure(&tree).unwrap();
    assert_eq!(measure.used, files);
    assert!(measure.news.is_empty());
    write(&tree, DECEMBER_NEW, 4096);
    let new = blocks(&tree, DECEMBER_NEW);
    assert!(new > 0 && new < 20_480);
    assert_eq!(room.measure(&tree).unwrap().used, files + new);

    room.charge(DECEMBER, 20_480);
    let measure = room.measure(&tree).unwrap();
    assert_eq!(measure.used, files + 20_480);
    assert_eq!(
        measure.news,
        BTreeMap::from([(DECEMBER_NEW.to_owned(), 20_480)])
    );
    std::fs::remove_file(tree.path().join(DECEMBER_NEW)).unwrap();
    assert_eq!(room.measure(&tree).unwrap().used, files);
    write(&tree, DECEMBER_NEW, 4096);
    assert_eq!(room.measure(&tree).unwrap().used, files + new);
    let months: Vec<(i32, u8)> = room.measure(&tree).unwrap().files.into_keys().collect();
    assert_eq!(months, [(2026, 11), (2026, 12)]);
}

/// The measure and the retire go through the held root, which every write reaches. Another
/// process renames the root aside and puts a directory with an empty `rollups/` at its name. The
/// files still count, the charge of the listed `.new` still stands, and a retired file that a
/// reader holds still counts after its unlink. Break: list or stat through the path of the root.
#[test]
fn the_measure_reads_the_held_root_after_the_root_moves() {
    let (root, _recorder, tree) = store(8192, 4096);
    write(&tree, DECEMBER_NEW, 4096);
    let out = tree.backups_out().unwrap().unwrap();
    let room = least();
    let (november, december) = (blocks(&tree, NOVEMBER), blocks(&tree, DECEMBER));
    room.charge(DECEMBER, 20_480);
    let before = room.measure(&tree).unwrap();
    assert_eq!(before.used, november + december + 20_480);
    assert_eq!(before.files.len(), 2);

    let (telemetry, aside) = (root.path().join("telemetry"), root.path().join("aside"));
    std::fs::rename(&telemetry, &aside).unwrap();
    std::fs::create_dir_all(telemetry.join("rollups")).unwrap();
    assert_eq!(room.measure(&tree).unwrap(), before);
    let reader = std::fs::File::open(aside.join(NOVEMBER)).unwrap();
    room.retire(&tree, NOVEMBER).unwrap();
    tree.remove(&out, NOVEMBER).unwrap();
    assert!(!aside.join(NOVEMBER).exists());
    assert_eq!(room.measure(&tree).unwrap().used, before.used);
    drop(reader);
    gone_reader(
        room.measure(&tree).unwrap().used,
        december + 20_480,
        november,
    );
}
