//! The tests of the account on real files: the charge of each op, the settle at a sync, a measure
//! past the charge or one that fails, a file system with no `fallocate`, and the count of the
//! segment files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustix::io::Errno;

use super::{Account, NoRoom, Policy, bind};
use crate::durable::hooks::Recorder;
use crate::durable::{DurableError, Room, Step, Tree};
use crate::flow::testing::free;

const DAY: &str = "log/2026/12/06";

/// A state root with a tree whose account holds `limit` bytes, a target of half of it, and eight
/// segment files at most.
pub(super) fn bound(limit: u64) -> (tempfile::TempDir, Tree, Arc<Account>) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let policy = Policy {
        limit,
        target: limit / 2,
        max_segments: 8,
    };
    let account = bind(&tree, policy).unwrap();
    (root, tree, account)
}

/// The bytes of the blocks of each file under `log/` of `tree`, by `stat`.
pub(super) fn on_disk(tree: &Tree) -> u64 {
    crate::segment::stat_files(tree, "log")
        .unwrap()
        .iter()
        .map(|(_, stat)| super::blocks(stat))
        .sum()
}

fn segment(n: u32) -> String {
    format!("{DAY}/{n:03}.seg")
}

fn no_room(result: Result<(), DurableError>) -> NoRoom {
    match result {
        Err(DurableError::NoRoom { why, .. }) => why,
        other => panic!("not refused for room: {other:?}"),
    }
}

/// The blocks on the disk never pass the account, and the account never passes its bound, after
/// each op: appends, an `fallocate`, a cut, a rewrite and its rename, and a delete.
#[test]
fn the_account_holds_the_blocks_of_every_op_and_never_passes_its_bound() {
    let limit = 24 << 20;
    let (_root, tree, account) = bound(limit);
    let check = |what: &str| {
        let usage = account.usage();
        let disk = on_disk(&tree);
        assert!(
            disk <= usage.bytes,
            "{what}: {disk} on the disk, {} in the account",
            usage.bytes
        );
        assert!(usage.bytes <= limit, "{what}: {} past {limit}", usage.bytes);
    };
    let file = tree.create(&segment(1)).unwrap();
    check("create");
    let chunk = vec![7u8; 300_000];
    let mut at = 0;
    for _ in 0..20 {
        file.write_at(at, &chunk).unwrap();
        at += chunk.len() as u64;
        check("write");
    }
    file.sync_data().unwrap();
    check("sync");
    file.allocate(at, 8 << 20).unwrap();
    check("allocate");
    file.sync_data().unwrap();
    check("sync after allocate");
    file.cut(at).unwrap();
    file.sync_data().unwrap();
    check("cut");
    drop(file);
    let mut rewrite = tree.rewrite(&segment(1)).unwrap();
    rewrite.write(&chunk).unwrap();
    check("rewrite");
    rewrite
        .finish(&tree.backups_out().unwrap().unwrap())
        .unwrap();
    check("rename");
    tree.remove(&tree.backups_out().unwrap().unwrap(), &segment(1))
        .unwrap();
    check("delete");
    assert_eq!(account.usage().segments, 0);
    // The writes stop short of the bound: the refused one wrote nothing.
    let file = tree.create(&segment(2)).unwrap();
    let mut at = 0;
    let refused = loop {
        match file.write_at(at, &chunk) {
            Ok(()) => at += chunk.len() as u64,
            Err(error) => break error,
        }
        check("write to the bound");
    };
    assert!(refused.is_no_room(), "{refused}");
    assert_eq!(file.size().unwrap(), at);
    file.sync_data().unwrap();
    check("sync at the bound");
}

/// A charge stays until a sync settles it: no measure lowers it before, so a delayed allocation
/// finds its room still there, and room that another file asks for is refused meanwhile.
#[test]
fn a_reservation_stays_until_a_sync_of_its_file_settles_it() {
    let (_root, tree, account) = bound(4 << 20);
    let measures = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&measures);
    *account.measure.lock().unwrap() = Some(Box::new(move |_, measured| {
        counted.fetch_add(1, Ordering::AcqRel);
        measured
    }));
    let one = tree.create(&segment(1)).unwrap();
    let other = tree.create(&segment(2)).unwrap();
    one.write_at(0, &vec![1u8; 3 << 20]).unwrap();
    let held = account.usage().bytes;
    assert!(held >= 3 << 20, "{held}");
    assert_eq!(
        measures.load(Ordering::Acquire),
        0,
        "no measure before a sync"
    );
    // The room of the reservation is not given to another file.
    assert!(
        other
            .write_at(0, &vec![2u8; 1 << 20])
            .unwrap_err()
            .is_no_room()
    );
    one.sync_data().unwrap();
    assert_eq!(measures.load(Ordering::Acquire), 1);
    let settled = account.usage().bytes;
    assert!(settled <= held, "{settled} after the sync, {held} before");
    assert!(settled >= on_disk(&tree));
}

/// A measure that fails keeps the reservation and refuses every growth until a later measure of
/// that file works.
#[test]
fn a_measure_that_fails_keeps_its_reservation_and_refuses_growth() {
    let (_root, tree, account) = bound(16 << 20);
    let fail = Arc::new(AtomicUsize::new(1));
    let failing = Arc::clone(&fail);
    *account.measure.lock().unwrap() = Some(Box::new(move |_, measured| {
        match failing.load(Ordering::Acquire) {
            0 => measured,
            _ => Err(io::Error::other("the fstat failed")),
        }
    }));
    let file = tree.create(&segment(1)).unwrap();
    file.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    let before = account.usage().bytes;
    file.sync_data().unwrap();
    let usage = account.usage();
    assert_eq!(usage.bytes, before, "the reservation stays");
    assert_eq!(usage.unmeasured, 1);
    assert_eq!(no_room(file.fits(1 << 20, 4096)), NoRoom::Unmeasured);
    assert!(file.write_at(1 << 20, b"more").unwrap_err().is_no_room());
    fail.store(0, Ordering::Release);
    file.sync_data().unwrap();
    assert_eq!(account.usage().unmeasured, 0);
    file.write_at(1 << 20, b"more").unwrap();
}

/// A measure past the charge refuses every growth until the log is back within its target. Then
/// growth comes back, and a second excess refuses it again.
#[test]
fn an_allocation_past_its_charge_refuses_growth_until_the_log_is_within_its_target() {
    let (_root, tree, account) = bound(16 << 20);
    let extra = Arc::new(AtomicUsize::new(0));
    let adds = Arc::clone(&extra);
    *account.measure.lock().unwrap() = Some(Box::new(move |_, measured| {
        let more = adds.swap(0, Ordering::AcqRel) as u64;
        measured.map(|bytes| bytes + more)
    }));
    let big = tree.create(&segment(1)).unwrap();
    big.write_at(0, &vec![1u8; 6 << 20]).unwrap();
    big.sync_data().unwrap();
    let small = tree.create(&segment(2)).unwrap();
    small.write_at(0, b"head").unwrap();
    extra.store(4 << 20, Ordering::Release);
    small.sync_data().unwrap();
    let usage = account.usage();
    assert!(usage.overrun);
    assert_eq!(usage.excesses, 1);
    assert!(
        usage.bytes > 8 << 20,
        "above the target of 8 MiB: {}",
        usage.bytes
    );
    // Every growth is refused, also one that fits the bound.
    assert_eq!(no_room(small.fits(4, 1)), NoRoom::Overrun);
    assert!(small.write_at(4, b"x").unwrap_err().is_no_room());
    // The prune brings the log within its target: growth comes back.
    drop(big);
    tree.remove(&tree.backups_out().unwrap().unwrap(), &segment(1))
        .unwrap();
    small.write_at(4, b"x").unwrap();
    assert!(!account.usage().overrun);
    // The measure of the first excess is the charge now: a second one must pass it, and the
    // target too, or the refusal ends at once.
    extra.store(10 << 20, Ordering::Release);
    small.sync_data().unwrap();
    let usage = account.usage();
    assert!(usage.overrun);
    assert_eq!(usage.excesses, 2);
    assert_eq!(no_room(small.fits(5, 1)), NoRoom::Overrun);
}

/// Where the file system gives no `fallocate`, each write is charged as the allocation of its range,
/// and the measure after its sync settles it. A larger measure refuses growth.
#[test]
fn a_file_system_with_no_fallocate_charges_each_write_and_settles_it() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(16 << 20, 1 << 20)).unwrap();
    let path = format!("telemetry/{}", segment(1));
    recorder.fail(Step::Allocate, &path, Errno::OPNOTSUPP);
    let file = tree.create(&segment(1)).unwrap();
    let start = recorder.mark();
    file.write_at(0, &vec![3u8; 100_000]).unwrap();
    file.write_at(100_000, &vec![3u8; 100_000]).unwrap();
    let lines = recorder.lines(start);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("fallocate"))
            .count(),
        1,
        "the second write knows that the call is missing: {lines:?}"
    );
    let charged = account.usage().bytes;
    assert!(charged >= 200_000, "{charged}");
    file.sync_data().unwrap();
    let settled = account.usage().bytes;
    assert!(settled <= charged && settled >= on_disk(&tree), "{settled}");
    *account.measure.lock().unwrap() = Some(Box::new(|_, measured| {
        measured.map(|bytes| bytes + (12 << 20))
    }));
    file.write_at(200_000, b"more").unwrap();
    file.sync_data().unwrap();
    assert!(account.usage().overrun);
}

/// Where `fallocate` is missing, a request of room gives no blocks: each later write in that range
/// is still charged its data blocks, so a sync that settles the first write leaves no room that
/// the file can take for free.
#[test]
fn a_request_of_room_that_the_file_system_refuses_charges_each_later_write() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    recorder.fail(
        Step::Allocate,
        &format!("telemetry/{}", segment(1)),
        Errno::OPNOTSUPP,
    );
    let file = tree.create(&segment(1)).unwrap();
    assert_eq!(file.allocate(0, 8 << 20).unwrap(), Room::Unsupported);
    for at in [0, 1 << 20] {
        let before = account.usage().bytes;
        file.write_at(at, &vec![4u8; 1 << 20]).unwrap();
        let charged = account.usage().bytes;
        assert!(
            charged >= before + (1 << 20),
            "the write at {at} is charged its data blocks: {before} then {charged}"
        );
        file.sync_data().unwrap();
        let usage = account.usage();
        assert!(!usage.overrun, "{usage:?}");
        assert!(usage.bytes >= on_disk(&tree), "{usage:?}");
    }
}

/// A step of room and a write each fit alone, and the two together do not: `fits_room` charges the
/// step and the write after it as one.
#[test]
fn a_step_of_room_fits_only_with_the_write_after_it() {
    let (_root, tree, account) = bound(4 << 20);
    let file = tree.create(&segment(1)).unwrap();
    file.write_at(0, b"head").unwrap();
    file.sync_data().unwrap();
    let used = account.usage().bytes;
    let left = (4 << 20) - used;
    // Each is six tenths of the room that is left, in whole blocks.
    let part = (left * 6 / 10) & !4095;
    assert!(file.fits_room(part, 4, 1), "the step alone");
    assert!(file.fits_room(0, 4, part), "the write alone");
    assert!(!file.fits_room(part, part, part), "the step and its write");
    // `fits_room` charges nothing.
    assert_eq!(account.usage().bytes, used);
}

/// A measure that fails on a file that no sync comes to again does not refuse growth for good:
/// the next request of growth measures that file again.
#[test]
fn a_failed_measure_of_a_file_that_is_not_synced_again_is_measured_at_the_next_growth() {
    let (_root, tree, account) = bound(16 << 20);
    let fail = Arc::new(AtomicUsize::new(1));
    let failing = Arc::clone(&fail);
    *account.measure.lock().unwrap() = Some(Box::new(move |_, measured| {
        match failing.load(Ordering::Acquire) {
            0 => measured,
            _ => Err(io::Error::other("the fstat failed")),
        }
    }));
    let one = tree.create(&segment(1)).unwrap();
    one.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    one.sync_data().unwrap();
    drop(one);
    assert_eq!(account.usage().unmeasured, 1);
    let other = tree.create(&segment(2)).unwrap();
    assert!(other.write_at(0, b"head").unwrap_err().is_no_room());
    fail.store(0, Ordering::Release);
    other.write_at(0, b"head").unwrap();
    let usage = account.usage();
    assert_eq!(usage.unmeasured, 0);
    assert!(usage.bytes >= on_disk(&tree), "{usage:?}");
}

/// The charge of a file stays while a descriptor that writes it lives, also after a delete of its
/// path: a write after the delete is charged, and its blocks leave the account only with the
/// descriptor.
#[test]
fn a_file_that_a_descriptor_still_writes_keeps_its_charge_after_its_delete() {
    let (_root, tree, account) = bound(16 << 20);
    let file = tree.create(&segment(1)).unwrap();
    file.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    file.sync_data().unwrap();
    tree.remove(&tree.backups_out().unwrap().unwrap(), &segment(1))
        .unwrap();
    let before = account.usage().bytes;
    assert!(before >= 1 << 20, "{before}");
    file.write_at(1 << 20, &vec![1u8; 1 << 20]).unwrap();
    assert!(account.usage().bytes >= before + (1 << 20));
    drop(file);
    assert_eq!(account.usage().bytes, on_disk(&tree));
}

/// A new segment file that passes the most of the log is refused before it is made, and a delete
/// frees its slot. A file that is no segment takes no slot.
#[test]
fn the_count_of_the_segment_files_refuses_one_more_than_the_most() {
    let (_root, tree, account) = bound(64 << 20);
    let files: Vec<_> = (1..=8).map(|n| tree.create(&segment(n)).unwrap()).collect();
    assert_eq!(account.usage().segments, 8);
    let refused = tree.create(&segment(9)).unwrap_err();
    assert!(matches!(
        refused,
        DurableError::NoRoom {
            why: NoRoom::Count,
            ..
        }
    ));
    assert!(!tree.path().join(segment(9)).exists());
    assert_eq!(no_room(tree.fits_new(&segment(9), 10)), NoRoom::Count);
    tree.create(&format!("{DAY}/notes.txt")).unwrap();
    drop(files);
    tree.remove(&tree.backups_out().unwrap().unwrap(), &segment(3))
        .unwrap();
    tree.create(&segment(9)).unwrap();
    assert_eq!(account.usage().segments, 8);
}

/// The bind measures each file that stands, and a second bind gives the first account.
#[test]
fn the_bind_measures_each_file_of_the_log_and_binds_once() {
    let root = tempfile::tempdir().unwrap();
    {
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        let file = tree.create(&segment(1)).unwrap();
        file.write_at(0, &vec![5u8; 1 << 20]).unwrap();
        file.sync_data().unwrap();
        tree.create(&format!(
            "{DAY}/{}.new",
            segment(2).rsplit('/').next().unwrap()
        ))
        .unwrap();
    }
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 8 << 20)).unwrap();
    let usage = account.usage();
    assert_eq!(usage.bytes, on_disk(&tree));
    assert!(usage.bytes >= 1 << 20);
    assert_eq!(usage.segments, 1);
    let again = bind(&tree, Policy::of(1, 1)).unwrap();
    assert!(Arc::ptr_eq(&account, &again));
    assert_eq!(again.policy().limit, 64 << 20);
}

/// The bind charges each regular file under `log/` at any depth, also one whose name is no UTF-8.
#[test]
fn the_bind_charges_each_file_of_the_log_at_any_depth_and_by_any_name() {
    use std::os::unix::ffi::OsStrExt;

    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let log = tree.path().join("log");
    let deep = log.join("a/b/c/d/e");
    std::fs::create_dir_all(&deep).unwrap();
    let odd = log.join(std::ffi::OsStr::from_bytes(b"2026\xff"));
    std::fs::create_dir_all(&odd).unwrap();
    let files = [
        deep.join("x"),
        odd.join(std::ffi::OsStr::from_bytes(b"y\xfe")),
    ];
    let mut blocks = 0;
    for file in &files {
        std::fs::write(file, vec![5u8; 300_000]).unwrap();
        let stat = rustix::fs::stat(file).unwrap();
        blocks += super::blocks(&stat);
    }
    assert!(blocks > 0);
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    assert_eq!(account.usage().bytes, blocks);
}

/// A set aside from one place of the log to another keeps the charge of the file: it is a rename
/// for the account, and the charge goes with the delete of its new name.
#[test]
fn a_set_aside_inside_the_log_keeps_the_charge_of_its_file() {
    let (_root, tree, account) = bound(16 << 20);
    let file = tree.create(&segment(1)).unwrap();
    file.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let charged = account.usage().bytes;
    assert!(charged >= 1 << 20, "{charged}");
    let out = tree.backups_out().unwrap().unwrap();
    let aside = "log/aside/001.seg";
    let moved = tree.set_aside(&out, &segment(1), aside).unwrap();
    assert_eq!(moved, crate::durable::SetAside::Moved);
    assert_eq!(account.usage().bytes, charged);
    assert_eq!(account.usage().bytes, on_disk(&tree));
    tree.remove(&out, aside).unwrap();
    assert_eq!(account.usage().bytes, on_disk(&tree));
    assert!(account.usage().bytes < charged);
}

/// A file of `set-aside/` is in the account as a file of `log/` is: its writes take their charge,
/// and its delete gives the charge back. Break: `in_log` holds `log/` alone.
#[test]
fn a_file_of_set_aside_takes_its_charge_and_its_delete_gives_it_back() {
    let (_root, tree, account) = bound(16 << 20);
    tree.make_folders(crate::segment::SET_ASIDE).unwrap();
    let aside = "set-aside/log-2026-12-06-001.seg.damaged-20261206T101500Z";
    let file = tree.create(aside).unwrap();
    file.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let stat = rustix::fs::stat(tree.path().join(aside)).unwrap();
    let blocks = super::blocks(&stat);
    assert!(blocks >= 1 << 20, "{blocks}");
    assert!(account.generation(aside).is_some());
    assert_eq!(account.usage().bytes, on_disk(&tree) + blocks);
    let out = tree.backups_out().unwrap().unwrap();
    tree.remove(&out, aside).unwrap();
    assert_eq!(account.generation(aside), None);
    assert_eq!(account.usage().bytes, on_disk(&tree));
}

/// A file that comes into the log from outside it takes its charge and its slot before the move: a
/// file that passes the bound, or a segment past the most segment files, is refused, and neither
/// name changes. One that fits is charged its blocks.
#[test]
fn a_file_that_comes_into_the_log_is_refused_where_it_does_not_fit() {
    let (_root, tree, account) = bound(4 << 20);
    let outside = tree.path().join("aside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("big"), vec![1u8; 5 << 20]).unwrap();
    std::fs::write(outside.join("small"), vec![1u8; 100_000]).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let before = account.usage();
    let to = segment(9);
    match tree.set_aside(&out, "aside/big", &to) {
        Err(DurableError::NoRoom { why, .. }) => assert_eq!(why, NoRoom::Bound),
        other => panic!("not refused: {other:?}"),
    }
    assert!(outside.join("big").exists());
    assert!(!tree.path().join(&to).exists());
    assert_eq!(account.usage(), before);
    // Eight segment files, the most: one more is refused.
    for n in 1..=8 {
        tree.create(&segment(n)).unwrap();
    }
    let full = account.usage();
    match tree.set_aside(&out, "aside/small", &segment(10)) {
        Err(DurableError::NoRoom { why, .. }) => assert_eq!(why, NoRoom::Count),
        other => panic!("not refused: {other:?}"),
    }
    assert!(outside.join("small").exists());
    assert!(!tree.path().join(segment(10)).exists());
    assert_eq!(account.usage(), full);
    // A file that is no segment fits.
    let moved = tree
        .set_aside(&out, "aside/small", "log/aside/small")
        .unwrap();
    assert_eq!(moved, crate::durable::SetAside::Moved);
    let usage = account.usage();
    assert_eq!(usage.segments, full.segments);
    assert!(usage.bytes >= full.bytes + 100_000, "{usage:?}");
    assert_eq!(usage.bytes, on_disk(&tree));
}

/// A move across two folders of the log whose link works and whose unlink fails leaves the file at
/// both names: each keeps the blocks charged, so a delete of the first name leaves the second one
/// charged.
#[test]
fn a_move_that_stops_after_its_link_keeps_the_new_name_charged() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    let file = tree.create(&segment(1)).unwrap();
    file.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let charged = account.usage().bytes;
    recorder.fail(
        Step::Unlink,
        &format!("telemetry/{}", segment(1)),
        Errno::IO,
    );
    let out = tree.backups_out().unwrap().unwrap();
    let aside = "log/aside/001.seg";
    tree.set_aside(&out, &segment(1), aside).unwrap_err();
    assert!(tree.path().join(segment(1)).exists());
    assert!(tree.path().join(aside).exists());
    assert!(account.usage().bytes >= charged, "{:?}", account.usage());
    tree.remove(&out, &segment(1)).unwrap();
    let usage = account.usage();
    assert!(usage.bytes >= charged, "{usage:?}");
    assert_eq!(usage.bytes, on_disk(&tree));
}

/// A move from outside the log that stopped after its link leaves the file charged once at its new
/// name. Where the stat of the new name fails, the same move again keeps both names: it is taken.
/// Else it ends the move: it syncs the folder of the new name, then unlinks the old name, and
/// charges nothing more. The delete of the new name gives its charge back. Breaks: give `Taken`
/// where the account holds the file at the new name; drop the sync of the folder of the new name
/// where it holds the file; take a failed stat for the same file.
#[test]
fn a_move_into_the_log_again_after_its_link_ends_the_move_and_charges_nothing_more() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    // The file outside the log comes through the tree, so the recorder knows its name.
    tree.make_folders("aside").unwrap();
    let file = tree.create("aside/x").unwrap();
    file.write_at(0, &vec![1u8; 300_000]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let outside = tree.path().join("aside");
    recorder.fail(Step::Unlink, "telemetry/aside/x", Errno::IO);
    let out = tree.backups_out().unwrap().unwrap();
    let to = segment(9);
    tree.set_aside(&out, "aside/x", &to).unwrap_err();
    assert!(outside.join("x").exists());
    assert!(tree.path().join(&to).exists());
    let once = account.usage();
    assert_eq!(once.segments, 1);
    assert_eq!(once.bytes, on_disk(&tree));
    let at_to = tree.path().join(&to);
    crate::durable::hooks::fail_stat(at_to.clone());
    let kept = tree.set_aside(&out, "aside/x", &to).unwrap();
    assert_eq!(kept, crate::durable::SetAside::Taken);
    assert!(!crate::durable::hooks::stat_fails(&at_to));
    assert!(outside.join("x").exists());
    assert_eq!(account.usage(), once);
    let mark = recorder.mark();
    let again = tree.set_aside(&out, "aside/x", &to).unwrap();
    assert_eq!(again, crate::durable::SetAside::Moved);
    assert!(!outside.join("x").exists());
    assert!(tree.path().join(&to).exists());
    assert_eq!(account.usage(), once);
    let lines = recorder.lines(mark);
    let at = |line: &str| lines.iter().position(|one| one == line);
    let synced = at(&format!("fsync telemetry/{DAY}")).expect("a sync of the folder of `to`");
    let unlinked = at("unlink telemetry/aside/x").expect("the unlink");
    assert!(synced < unlinked, "{lines:?}");
    tree.remove(&out, &to).unwrap();
    let usage = account.usage();
    assert_eq!(usage.bytes, on_disk(&tree));
    assert_eq!(usage.segments, 0);
}

/// A file of the log that is no segment takes the slot of one where it moves to the name of a
/// segment: at the most segment files the move is refused, and neither name changes.
#[test]
fn a_move_inside_the_log_to_the_name_of_a_segment_takes_a_slot() {
    let (_root, tree, account) = bound(16 << 20);
    for n in 1..=8 {
        tree.create(&segment(n)).unwrap();
    }
    tree.make_folders("log/aside").unwrap();
    let small = tree.create("log/aside/small").unwrap();
    small.write_at(0, b"small").unwrap();
    small.sync_data().unwrap();
    drop(small);
    let before = account.usage();
    let out = tree.backups_out().unwrap().unwrap();
    match tree.set_aside(&out, "log/aside/small", &segment(9)) {
        Err(DurableError::NoRoom { why, .. }) => assert_eq!(why, NoRoom::Count),
        other => panic!("not refused: {other:?}"),
    }
    assert!(tree.path().join("log/aside/small").exists());
    assert!(!tree.path().join(segment(9)).exists());
    assert_eq!(account.usage(), before);
    // The file still stands at its name for the account: its delete gives its charge back.
    tree.remove(&out, "log/aside/small").unwrap();
    assert_eq!(account.usage().bytes, on_disk(&tree));
}

/// A new live entry of a path ends the entry that stood there before, at a rename and at the end
/// of a move into the log, so no name holds two charges.
#[test]
fn a_name_that_a_new_entry_takes_gives_back_the_charge_of_the_old_one() {
    let (_root, _tree, account) = bound(16 << 20);
    let old = account.add("log/x", (1, 1), 4096);
    let new = account.admit("log/x", (1, 2), 8192).unwrap();
    account.retired(new, false);
    assert_eq!(account.usage().bytes, 8192);
    assert_eq!(account.generation("log/x"), Some(new));
    assert_eq!(account.identity(old), None);
    let other = account.add("log/y", (1, 3), 4096);
    account.renamed(other, "log/x");
    assert_eq!(account.usage().bytes, 4096);
    assert_eq!(account.generation("log/x"), Some(other));
}

/// A move into the log toward a name that another, larger file holds finds the name taken: its
/// admission goes back and the entry of that file stays, also where a stat of that name fails. The
/// check whether that name holds the same file takes the stat that fails, and a stat that fails
/// never ends a move: the name is taken.
#[test]
fn a_move_into_the_log_toward_a_taken_name_keeps_the_entry_of_the_file_there() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    let there = tree.create(&segment(9)).unwrap();
    there.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    there.sync_data().unwrap();
    drop(there);
    tree.make_folders("aside").unwrap();
    let small = tree.create("aside/x").unwrap();
    small.write_at(0, &vec![2u8; 100_000]).unwrap();
    small.sync_data().unwrap();
    drop(small);
    let before = account.usage();
    assert!(before.bytes >= 1 << 20, "{before:?}");
    let to = tree.path().join(segment(9));
    crate::durable::hooks::fail_stat(to.clone());
    let out = tree.backups_out().unwrap().unwrap();
    let moved = tree.set_aside(&out, "aside/x", &segment(9)).unwrap();
    assert_eq!(moved, crate::durable::SetAside::Taken);
    assert_eq!(account.usage(), before);
    // The check of the same file spent the fault.
    assert!(!crate::durable::hooks::stat_fails(&to));
    tree.remove(&out, &segment(9)).unwrap();
    assert_eq!(account.usage().bytes, on_disk(&tree));
}

/// A move into the log toward a name that another file holds, where the check of that name fails
/// before the link and so does the stat of the name after it: the move fails, its admission goes
/// back, and the entry of the file there stays.
#[test]
fn a_failed_move_into_the_log_whose_stat_of_the_new_name_fails_keeps_the_entry_there() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    let there = tree.create(&segment(9)).unwrap();
    there.write_at(0, &vec![1u8; 1 << 20]).unwrap();
    there.sync_data().unwrap();
    drop(there);
    let other = account.generation(&segment(9)).unwrap();
    tree.make_folders("aside").unwrap();
    let small = tree.create("aside/x").unwrap();
    small.write_at(0, &vec![2u8; 100_000]).unwrap();
    small.sync_data().unwrap();
    drop(small);
    let before = account.usage();
    let to = tree.path().join(segment(9));
    crate::durable::hooks::fail_check(to.clone());
    crate::durable::hooks::fail_stat(to.clone());
    let out = tree.backups_out().unwrap().unwrap();
    let moved = tree.set_aside(&out, "aside/x", &segment(9));
    assert!(
        matches!(
            moved,
            Err(DurableError::Failed {
                step: Step::Stat,
                ..
            })
        ),
        "{moved:?}"
    );
    // Both faults were spent.
    assert!(!crate::durable::hooks::check_fails(&to));
    assert!(!crate::durable::hooks::stat_fails(&to));
    assert_eq!(account.usage(), before);
    assert_eq!(account.generation(&segment(9)), Some(other));
    tree.remove(&out, &segment(9)).unwrap();
    assert_eq!(account.usage().bytes, on_disk(&tree));
}

/// A move into the log again on a stopped tree is refused as stopped, before any step of the
/// account.
#[test]
fn a_move_into_the_log_again_on_a_stopped_tree_is_refused_as_stopped() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.make_folders(DAY).unwrap();
    let account = bind(&tree, Policy::of(64 << 20, 1 << 20)).unwrap();
    tree.make_folders("aside").unwrap();
    let file = tree.create("aside/x").unwrap();
    file.write_at(0, &vec![1u8; 100_000]).unwrap();
    file.sync_data().unwrap();
    drop(file);
    recorder.fail(Step::Unlink, "telemetry/aside/x", Errno::IO);
    let out = tree.backups_out().unwrap().unwrap();
    tree.set_aside(&out, "aside/x", &segment(9)).unwrap_err();
    let once = account.usage();
    recorder.fail(Step::Sync, "telemetry", Errno::IO);
    assert!(tree.make_folders("other").is_err());
    let again = tree.set_aside(&out, "aside/x", &segment(9));
    assert!(
        matches!(again, Err(DurableError::Stopped { .. })),
        "{again:?}"
    );
    assert_eq!(account.usage(), once);
}

/// The value of the sample `name` of the page of `handle`, or 0 where the page has none.
fn sample(handle: &metrics_exporter_prometheus::PrometheusHandle, name: &str) -> f64 {
    handle
        .render()
        .lines()
        .find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix(' ')?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0.0)
}

/// The report of the account sets the gauge of the bytes to its charge and the gauge of the
/// segments to its count of segment files, and both follow the delete of a segment. Break: add
/// the count to the gauge in place of setting it.
#[test]
fn the_report_of_the_account_follows_its_charge_and_its_segments() {
    let (_root, _tree, account) = bound(16 << 20);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let first = account.add(&segment(1), (1, 1), 8192);
    account.add(&segment(2), (1, 2), 4096);
    account.add("log/other", (1, 3), 4096);
    metrics::with_local_recorder(&recorder, || account.report());
    assert_eq!(sample(&handle, crate::telemetry::SEGMENTS), 2.0);
    assert_eq!(sample(&handle, crate::telemetry::BYTES), 16_384.0);
    assert_eq!(account.retire(&segment(1)), Some(first));
    account.retired(first, true);
    metrics::with_local_recorder(&recorder, || account.report());
    assert_eq!(sample(&handle, crate::telemetry::SEGMENTS), 1.0);
    assert_eq!(sample(&handle, crate::telemetry::BYTES), 8192.0);
    assert_eq!(account.usage().bytes, 8192);
}
