//! The copy of the tree under the holds of a backup: a write of the writer at each point of the
//! copy, the month files at their cut in each order, a segment that grows or is written in
//! place while it is copied, the holds over the whole copy, the names left out, the room of the
//! first walk, and the redactions of the target of a restore.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::rc::Rc;

use super::testing::{
    backup, backup_with, bytes_of, months, prune_lock, restored, row, seals, seals_past_frames,
};
use super::{Copied, CopyError, Point, TREE, copy_tree, target_redactions, tree_bytes};
use crate::Column;
use crate::OneIn;
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::frame::{self, Body, Position};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::part::{Part, Redaction};
use crate::rollup::bench::{Bench, in_the_log, in_the_seals, same};
use crate::rollup::{Closed, DAY_MS, HOUR_MS, OPEN_HOUR};

/// 2026-12-03 00:00 UTC, in milliseconds.
const DAY: i64 = 1_796_256_000_000;

/// The open hour of the tests: 2026-12-03 10:00 UTC.
const OPEN: i64 = DAY + 10 * HOUR_MS;

/// 2027-01-15 00:00 UTC.
const JANUARY: i64 = DAY + 43 * DAY_MS;

/// 2027-02-01 00:00 UTC.
const FEBRUARY: i64 = DAY + 60 * DAY_MS;

/// A far later time, past every hour of the tests.
const LATER: i64 = DAY + 80 * DAY_MS;

/// A start of the store of the archive in `staging` at a later time, which closes every hour
/// before it: the seals then hold each question of its log once.
fn restored_counts_once(staging: &Path) {
    let root = restored(staging);
    let (_bench, closed) = Bench::start(root.path(), LATER, OPEN_HOUR, 400);
    assert_eq!(closed, Closed::Done);
    let logged = in_the_log(root.path());
    let sealed = in_the_seals(root.path());
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// A store with rows in two hours, two segments, and the seal of the first hour.
fn store(root: &Path) -> Bench {
    let mut bench = Bench::fresh(root, OPEN);
    bench.rows(
        (0..4).map(|n| row(OPEN + n, "a.example", 1)).collect(),
        OneIn::EVERY,
    );
    assert_eq!(bench.flush(OPEN + HOUR_MS + 1), Closed::Done);
    bench.log.seal_for_redaction();
    bench.rows(
        (0..4)
            .map(|n| row(OPEN + HOUR_MS + 10 + n, "b.example", 2))
            .collect(),
        OneIn::EVERY,
    );
    crate::rollup::Log::sync(&mut bench.log).unwrap();
    bench
}

/// The reason of a close that a backup stopped, as the health says it.
const READS: &str = "a backup reads the month files";

/// The label of a point of a copy, apart from the order of the month files, the look at each
/// entry and the open of each segment.
fn label(point: &Point<'_>) -> Option<String> {
    match point {
        Point::Order(_) | Point::Owner(..) | Point::Opened(_) => None,
        other => Some(format!("{other:?}")),
    }
}

/// The labels of the points of a copy of the store that `setup` makes, in their order.
fn points_of(setup: impl Fn(&Path) -> Bench) -> Vec<String> {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let _bench = setup(root.path());
    let seen = Rc::new(RefCell::new(Vec::new()));
    let (_staging, copied) = backup_with(root.path(), {
        let seen = Rc::clone(&seen);
        move |point| seen.borrow_mut().extend(label(&point))
    });
    copied.unwrap();
    let seen = seen.borrow().clone();
    assert!(seen.len() >= 5, "{seen:?}");
    seen
}

/// A backup during the writes: at each point of the copy in turn, the writer appends rows of the
/// open hour and of the next, and closes the hour, which a seal ends where the lock is free. No
/// seal of the archive then covers a frame that its segments lack, and a start of the archive
/// counts each question once. Break: copy the segments before the cut of the month files.
#[test]
fn a_backup_during_the_writes_holds_no_seal_past_its_frames() {
    let points = points_of(store);
    for at in &points {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let bench = Rc::new(RefCell::new(store(root.path())));
        let now = Rc::new(Cell::new(OPEN + HOUR_MS + 100));
        let (staging, copied) = backup_with(root.path(), {
            let (bench, now, at) = (Rc::clone(&bench), Rc::clone(&now), at.clone());
            move |point| {
                if label(&point).as_ref() != Some(&at) {
                    return;
                }
                let mut bench = bench.borrow_mut();
                let hour = now.get() - now.get().rem_euclid(HOUR_MS);
                bench.rows(
                    vec![
                        row(now.get(), "c.example", 3),
                        row(hour + HOUR_MS + 5, "d.example", 4),
                    ],
                    OneIn::EVERY,
                );
                now.set(hour + 2 * HOUR_MS + 1);
                bench.flush(now.get());
            }
        });
        copied.unwrap();
        let archive = staging.path();
        assert!(
            seals_past_frames(archive).is_empty(),
            "at {at}: {:#?}",
            seals_past_frames(archive)
        );
        restored_counts_once(archive);
    }
}

/// A store with month files A (December), B (January) and C (February): rows of day d, the 3rd
/// of December, sealed in A, and the seals of the runs of empty hours in B and C.
fn three_months(root: &Path) -> Bench {
    let mut bench = Bench::fresh(root, OPEN);
    bench.rows(vec![row(OPEN + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(OPEN + HOUR_MS + 1), Closed::Done);
    assert_eq!(bench.flush(JANUARY + 1), Closed::Done);
    bench.rows(vec![row(JANUARY + 2, "b.example", 2)], OneIn::EVERY);
    assert_eq!(bench.flush(FEBRUARY + HOUR_MS + 1), Closed::Done);
    bench
}

/// Each order of three things.
const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// Month files A, B and C, copied in each of their six orders. At each point of the copy, the event
/// E: a late question of day d, whose close appends the first mark of day d to A, then a seal to C
/// that covers its frame. In each archive, a seal that covers the frame of E comes with the mark of
/// day d in A, and a start of the archive counts each question once. Break: each copy of a month
/// file goes to the end of its file, not to its size at the cut, so an archive holds the seal of C
/// and A with no mark.
#[test]
fn month_files_in_each_order_hold_no_seal_without_its_mark() {
    let d = DAY;
    for order in ORDERS {
        let set_order = move |point: &mut Point<'_>| {
            if let Point::Order(months) = point {
                let sorted = months.clone();
                **months = order.iter().map(|n| sorted[*n]).collect();
            }
        };
        let points = {
            let root = tempfile::tempdir().unwrap();
            let _recorder = Recorder::attach(root.path());
            let _bench = three_months(root.path());
            let seen = Rc::new(RefCell::new(Vec::new()));
            let (_staging, copied) = backup_with(root.path(), {
                let seen = Rc::clone(&seen);
                move |mut point| {
                    set_order(&mut point);
                    seen.borrow_mut().extend(label(&point));
                }
            });
            copied.unwrap();
            seen.borrow().clone()
        };
        for at in &points {
            let root = tempfile::tempdir().unwrap();
            let _recorder = Recorder::attach(root.path());
            let bench = Rc::new(RefCell::new(three_months(root.path())));
            assert!(
                !months(root.path()).day_not_exact(d),
                "a mark of day d before E"
            );
            let e: Rc<Cell<Option<Position>>> = Rc::new(Cell::new(None));
            // Under the cut, between two size reads, the close of E waits for the backup.
            let under = at.starts_with("Size(");
            let closed: Rc<RefCell<Option<Closed>>> = Rc::new(RefCell::new(None));
            let (staging, copied) = backup_with(root.path(), {
                let (bench, e, at, closed) = (
                    Rc::clone(&bench),
                    Rc::clone(&e),
                    at.clone(),
                    Rc::clone(&closed),
                );
                move |mut point| {
                    set_order(&mut point);
                    if label(&point).as_ref() != Some(&at) {
                        return;
                    }
                    let mut bench = bench.borrow_mut();
                    let late = bench.rows(vec![row(OPEN + 5, "e.example", 5)], OneIn::EVERY);
                    e.set(Some(late));
                    *closed.borrow_mut() = Some(bench.flush(FEBRUARY + 2 * HOUR_MS + 1));
                }
            });
            copied.unwrap();
            let archive = staging.path();
            let covers_e = seals(archive)
                .iter()
                .any(|seal| seal.covers.is_some() && seal.covers >= e.get());
            if covers_e {
                assert!(
                    months(archive).day_not_exact(d),
                    "order {order:?} at {at}: a seal covers E with no mark of its day"
                );
            }
            if under {
                assert!(
                    !covers_e,
                    "order {order:?} at {at}: a seal of E under the cut"
                );
                assert_eq!(
                    closed.borrow().clone(),
                    Some(Closed::Waits(READS.to_owned())),
                    "order {order:?} at {at}"
                );
                assert_eq!(
                    bench.borrow_mut().flush(FEBRUARY + 2 * HOUR_MS + 2),
                    Closed::Done
                );
            }
            assert!(
                months(root.path()).day_not_exact(d),
                "order {order:?} at {at}: E made no mark of day d"
            );
            restored_counts_once(archive);
        }
    }
}

/// The path below the tree of the newest segment of the store of `root`.
fn newest(root: &Path) -> String {
    let tree = root.join(TREE);
    let mut paths = crate::rollup::bench::segment_paths(&tree);
    paths.sort();
    paths.pop().unwrap()
}

/// The writer appends rows to the newest segment while the copy reads it, then rolls it and writes
/// on in the next one. The copy takes the segment up to its size at the start of its copy, with no
/// refusal, and a start of the archive counts each question once. Break: refuse a file that grew
/// while the copy read it.
#[test]
fn a_segment_that_grows_and_rolls_during_its_copy_is_copied_to_its_size() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = Rc::new(RefCell::new(store(root.path())));
    let path = newest(root.path());
    let size = bytes_of(root.path(), &path).len();
    let (staging, copied) = backup_with(root.path(), {
        let (bench, path) = (Rc::clone(&bench), path.clone());
        move |point| {
            if !matches!(point, Point::Inside(inside) if inside == path) {
                return;
            }
            let mut bench = bench.borrow_mut();
            bench.rows(vec![row(OPEN + HOUR_MS + 50, "c.example", 3)], OneIn::EVERY);
            crate::rollup::Log::sync(&mut bench.log).unwrap();
            bench.log.seal_for_redaction();
            bench.rows(vec![row(OPEN + HOUR_MS + 60, "d.example", 4)], OneIn::EVERY);
            crate::rollup::Log::sync(&mut bench.log).unwrap();
        }
    });
    let copied = copied.unwrap();
    assert!(copied.damaged.is_none());
    let staged = bytes_of(staging.path(), &path);
    assert_eq!(staged.len(), size);
    assert_eq!(staged, bytes_of(root.path(), &path)[..size]);
    restored_counts_once(staging.path());
}

/// Bytes that read as no frame, and hold no zero run that reads as a torn tail.
fn noise(len: usize) -> Vec<u8> {
    (0..len)
        .map(|n| u8::try_from(n % 251).unwrap().wrapping_mul(7) | 1)
        .collect()
}

/// The newest segment of a store, whose valid frames end at `E` and whose tail of `L - E`
/// bytes is noise: the size `L`, and `E`.
fn torn_newest(root: &Path) -> (String, usize) {
    let bench = store(root);
    drop(bench);
    let path = newest(root);
    let file = root.join(TREE).join(&path);
    let mut bytes = std::fs::read(&file).unwrap();
    let end = bytes.len();
    bytes.extend(noise(4 * end));
    std::fs::write(&file, &bytes).unwrap();
    (path, end)
}

/// Write the newest segment at `file` again in place from `end`: frames of gaps that decode,
/// past the size it had, as a start writes a gap where a torn tail was.
fn written_in_place(file: &Path, end: usize) {
    let size = std::fs::metadata(file).unwrap().len();
    written_past(file, end, usize::try_from(size).unwrap() + 512);
}

/// [`written_in_place`], with frames up to `past` bytes at least.
fn written_past(file: &Path, end: usize, past: usize) {
    let mut bytes = std::fs::read(file).unwrap();
    bytes.truncate(end);
    let mut number = 100;
    while bytes.len() < past {
        let gap = frame::Gap {
            from_at: OPEN,
            to_at: OPEN + 1_000,
            rows: Some(1),
            cause: frame::GapCause::Dropped,
        };
        bytes.extend(frame::write(number, &Body::Gap(gap)).unwrap());
        number += 1;
    }
    std::fs::write(file, &bytes).unwrap();
}

/// A write in place of the newest segment while the copy reads it: the copy holds noise below the
/// half and frames past it, damage within its size that the source never had. The scan of the copy
/// finds a frame that decodes after the end of its valid frames, and copies again. The archive then
/// holds the file as it is. Where each copy meets a write, the last copy stays and the report names
/// the segment. Breaks: no scan of the copy, or a scan only past the size of the copy.
#[test]
fn a_write_in_place_during_the_copy_of_the_newest_segment_copies_it_again() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (path, end) = torn_newest(root.path());
    let file = root.path().join(TREE).join(&path);
    let once = Rc::new(Cell::new(false));
    let (staging, copied) = backup_with(root.path(), {
        let (path, file, once) = (path.clone(), file.clone(), Rc::clone(&once));
        move |point| {
            if matches!(point, Point::Inside(inside) if inside == path) && !once.replace(true) {
                written_in_place(&file, end);
            }
        }
    });
    let copied = copied.unwrap();
    assert!(copied.damaged.is_none(), "{copied:?}");
    assert_eq!(
        bytes_of(staging.path(), &path),
        std::fs::read(&file).unwrap(),
        "the archive holds a mix"
    );
    // A write at each copy: the copy goes four times, and the report names the segment.
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let (path, end) = torn_newest(root.path());
    let file = root.path().join(TREE).join(&path);
    let copies = Rc::new(Cell::new(0));
    let (_staging, copied) = backup_with(root.path(), {
        let (path, file, copies) = (path.clone(), file.clone(), Rc::clone(&copies));
        move |point| {
            if matches!(point, Point::Inside(inside) if inside == path) {
                copies.set(copies.get() + 1);
                // Each write puts the frames at another offset, so each copy is a mix.
                let mut bytes = std::fs::read(&file).unwrap();
                let past = bytes.len() + 512;
                bytes.truncate(end);
                bytes.extend(noise(11 + 37 * copies.get()));
                std::fs::write(&file, &bytes).unwrap();
                written_past(&file, bytes.len(), past);
            }
        }
    });
    let copied = copied.unwrap();
    assert_eq!(copies.get(), 4);
    assert_eq!(copied.damaged, Some(format!("{TREE}/{path}")));
}

/// The newest segment, whose head is not whole at the list, as a segment that the writer makes
/// after the list: the writer ends its head after the list, or after the open of its copy and
/// before the size read of that copy. Its copy is scanned in both cases, so a write in place
/// during it copies it again, and the archive holds the file as it is. Break: scan a segment
/// whose head did not read at the list only where its head reads at the open of its copy.
#[test]
fn a_segment_whose_head_reads_only_at_its_copy_is_scanned_too() {
    for after_the_open in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let (path, end) = torn_newest(root.path());
        let file = root.path().join(TREE).join(&path);
        let whole = std::fs::read(&file).unwrap();
        std::fs::write(&file, &whole[..10]).unwrap();
        let once = Rc::new(Cell::new(false));
        let (staging, copied) = backup_with(root.path(), {
            let (path, file, once) = (path.clone(), file.clone(), Rc::clone(&once));
            move |point| match point {
                Point::Listed if !after_the_open => std::fs::write(&file, &whole).unwrap(),
                Point::Opened(opened) if after_the_open && opened == path => {
                    std::fs::write(&file, &whole).unwrap();
                }
                Point::Inside(inside) if inside == path && !once.replace(true) => {
                    written_in_place(&file, end);
                }
                _ => {}
            }
        });
        let copied = copied.unwrap();
        assert!(
            once.get(),
            "no copy of the segment, after the open: {after_the_open}"
        );
        assert!(copied.damaged.is_none(), "{copied:?}");
        assert_eq!(
            bytes_of(staging.path(), &path),
            std::fs::read(&file).unwrap(),
            "the archive holds a mix, after the open: {after_the_open}"
        );
    }
}

/// The name of the variable that tells the child process of the next test to copy under a low
/// limit of open descriptors.
const FEW_FILES: &str = "TADORU_TEST_BACKUP_FEW_FILES";

/// A tree of 300 segments copies whole, and its first walk counts it, under a limit of 128 open
/// descriptors: no step keeps one descriptor for each segment. The limit holds for the whole
/// process, so the test runs itself again in a child process, alone. Break: keep the descriptor
/// of each segment to the end of the copy.
#[test]
fn many_segments_copy_under_a_low_limit_of_descriptors() {
    if std::env::var_os(FEW_FILES).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backup::copy_tests::many_segments_copy_under_a_low_limit_of_descriptors",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(FEW_FILES, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let day = root.path().join(TREE).join("log/2026/12/03");
    std::fs::create_dir_all(&day).unwrap();
    for number in 1..=300 {
        std::fs::write(day.join(format!("{number:03}.seg")), b"x").unwrap();
    }
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    rustix::process::setrlimit(
        rustix::process::Resource::Nofile,
        rustix::process::Rlimit {
            current: Some(128),
            maximum: limit.maximum,
        },
    )
    .unwrap();
    assert_eq!(tree_bytes(root.path()).unwrap(), 300);
    let (_staging, copied) = backup(root.path());
    assert_eq!(copied.files.len(), 300);
}

/// A file of another owner that this user cannot read, as a month file and as a segment: the look
/// sees its owner before any open, so the copy leaves it out with its reason and goes on. A hook
/// gives the look another owner, as a test cannot make one with no root. Break: open each entry
/// before the look at its owner.
#[test]
fn a_file_of_another_owner_is_left_out_with_no_open() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    drop(store(root.path()));
    let tree = root.path().join(TREE);
    let segment = std::path::PathBuf::from(newest(root.path()))
        .with_file_name("099.seg")
        .to_str()
        .unwrap()
        .to_owned();
    let foreign = ["rollups/2026-11.rollup".to_owned(), segment];
    for path in &foreign {
        std::fs::write(tree.join(path), b"x").unwrap();
        std::fs::set_permissions(tree.join(path), std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let (_staging, copied) = backup_with(root.path(), |point| {
        if let Point::Owner(name, uid) = point
            && (name == "2026-11.rollup" || name == "099.seg")
        {
            *uid += 1;
        }
    });
    let copied = copied.unwrap();
    for path in &foreign {
        let named = format!("{TREE}/{path}");
        assert!(
            copied.left_out.iter().any(|(left, _)| *left == named),
            "{named} not left out: {:?}",
            copied.left_out
        );
        assert!(copied.files.iter().all(|(file, _)| *file != named));
    }
}

/// `prune.lock` is held against every rename, delete and set aside of the writer at each point of
/// the copy: from the list of the month files to the copy of the job file. Breaks: the hold goes
/// before the copy of `redaction.pending`, or it comes after the list.
#[test]
fn the_copy_holds_prune_lock_at_each_point() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let _bench = store(root.path());
    std::fs::write(root.path().join(TREE).join("redaction.pending"), b"job").unwrap();
    let lock = prune_lock(root.path());
    let points = Rc::new(RefCell::new(Vec::new()));
    let (staging, copied) = backup_with(root.path(), {
        let points = Rc::clone(&points);
        move |point| {
            let free = lock.try_exclusive().is_some();
            let at = match point {
                Point::Copied(path) => format!("the copy of {path}"),
                other => format!("{other:?}"),
            };
            points.borrow_mut().push((at, free));
        }
    });
    let copied = copied.unwrap();
    let points = points.borrow();
    assert!(
        points
            .iter()
            .any(|(at, _)| at == "the copy of redaction.pending"),
        "{points:?}"
    );
    assert!(points.iter().any(|(at, _)| at.starts_with("Order")));
    for (at, free) in points.iter() {
        assert!(!free, "prune.lock free at {at}");
    }
    assert!(
        prune_lock(root.path()).try_exclusive().is_some(),
        "the hold stays"
    );
    assert_eq!(bytes_of(staging.path(), "redaction.pending"), b"job");
    assert!(copied.copied_at.is_some());
}

/// The names that a backup leaves out, each named with its reason: each `.new` file, `set-aside/`,
/// `rollups.lock`, the side files of the part and its make, an unknown name, a link at the name of
/// a segment and of a day folder, and a FIFO. Only the month files, the segments and the job file
/// are staged, with modes 0600 and 0700. The first walk counts the same bytes. Break: copy each
/// entry that reads by its path, so the link brings a file from outside the tree.
#[test]
fn a_backup_leaves_out_what_it_must_and_names_it() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let _bench = store(root.path());
    let tree = root.path().join(TREE);
    let outside = root.path().join("outside");
    std::fs::create_dir_all(outside.join("day")).unwrap();
    std::fs::write(outside.join("001.seg"), b"outside").unwrap();
    std::fs::write(outside.join("day/001.seg"), b"outside").unwrap();
    std::fs::write(tree.join("redaction.pending"), b"job").unwrap();
    std::fs::write(tree.join("redaction.pending.new"), b"new").unwrap();
    std::fs::write(tree.join("rollups/2026-12.rollup.new"), b"new").unwrap();
    std::fs::write(tree.join("log/2026/12/03/009.seg.new"), b"new").unwrap();
    std::fs::create_dir_all(tree.join("set-aside")).unwrap();
    std::fs::write(tree.join("set-aside/x"), b"x").unwrap();
    std::fs::write(tree.join("state.sqlite"), b"part").unwrap();
    std::fs::write(tree.join("state.sqlite-wal"), b"wal").unwrap();
    std::fs::write(tree.join("state.sqlite.make"), b"make").unwrap();
    std::fs::write(tree.join("unknown"), b"?").unwrap();
    std::fs::write(tree.join("rollups/unknown"), b"?").unwrap();
    std::os::unix::fs::symlink(outside.join("001.seg"), tree.join("log/2026/12/03/007.seg"))
        .unwrap();
    std::os::unix::fs::symlink(outside.join("day"), tree.join("log/2026/12/04")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        tree.join("log/2026/12/03/008.seg"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let walked = tree_bytes(root.path()).unwrap();
    let (staging, copied) = backup(root.path());
    let left: Vec<&str> = copied
        .left_out
        .iter()
        .map(|(path, _)| path.as_str())
        .collect();
    for name in [
        "telemetry/redaction.pending.new",
        "telemetry/rollups/2026-12.rollup.new",
        "telemetry/log/2026/12/03/009.seg.new",
        "telemetry/set-aside",
        "telemetry/rollups.lock",
        "telemetry/state.sqlite-wal",
        "telemetry/state.sqlite.make",
        "telemetry/unknown",
        "telemetry/rollups/unknown",
        "telemetry/log/2026/12/03/007.seg",
        "telemetry/log/2026/12/03/008.seg",
        "telemetry/log/2026/12/04",
    ] {
        assert!(left.contains(&name), "{name} not left out: {left:?}");
    }
    assert!(
        !left.contains(&"telemetry/state.sqlite"),
        "the part is carried apart"
    );
    let staged: Vec<&str> = copied.files.iter().map(|(path, _)| path.as_str()).collect();
    assert!(
        staged.iter().all(|path| super::kind_of(path).is_some()),
        "{staged:?}"
    );
    assert!(staged.contains(&"telemetry/redaction.pending"));
    assert!(staged.contains(&"telemetry/rollups/2026-12.rollup"));
    assert!(
        !staging
            .path()
            .join("telemetry/log/2026/12/03/007.seg")
            .exists()
    );
    assert!(!staging.path().join("telemetry/log/2026/12/04").exists());
    assert!(!staging.path().join("telemetry/state.sqlite").exists());
    let total: u64 = copied.files.iter().map(|(_, bytes)| bytes).sum();
    assert_eq!(walked, total);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    for (path, _) in &copied.files {
        let mut at = staging.path().join(path);
        assert_eq!(mode(&at), 0o600, "{path}");
        while at.pop() && at != staging.path() {
            assert_eq!(mode(&at), 0o700, "{}", at.display());
        }
    }
}

/// A state root with no tree: no copy, no time of a copy, and no bytes. A tree that others can
/// write, or a link at its name, refuses.
#[test]
fn a_tree_that_is_missing_or_not_trusted() {
    let root = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let copied = copy_tree(root.path(), staging.path(), || Ok(()), |_| Ok(None)).unwrap();
    assert_eq!(copied, Copied::default());
    assert_eq!(tree_bytes(root.path()).unwrap(), 0);
    let tree = root.path().join(TREE);
    std::fs::create_dir(&tree).unwrap();
    std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o777)).unwrap();
    let refused = copy_tree(root.path(), staging.path(), || Ok(()), |_| Ok(None));
    assert!(
        matches!(refused, Err(CopyError::Untrusted { .. })),
        "{refused:?}"
    );
    std::fs::remove_dir(&tree).unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &tree).unwrap();
    let refused = copy_tree(root.path(), staging.path(), || Ok(()), |_| Ok(None));
    assert!(matches!(refused, Err(CopyError::Io { .. })), "{refused:?}");
}

/// A month file that a hook cuts below its size at the cut: the copy refuses it. A delete of the
/// lock file between two size reads, and a seal of the writer on the new file: the name no longer
/// names the held inode, so the copy refuses the cut. Break: no look at the name after the last
/// size read, so the cut misses the mark of the seal.
#[test]
fn a_month_file_cut_short_or_a_lock_that_moved_refuses_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let _bench = three_months(root.path());
    let month = root.path().join(TREE).join("rollups/2026-12.rollup");
    let (_staging, copied) = backup_with(root.path(), move |point| {
        if matches!(point, Point::Cut) {
            let bytes = std::fs::read(&month).unwrap();
            std::fs::write(&month, &bytes[..bytes.len() / 2]).unwrap();
        }
    });
    assert!(matches!(copied, Err(CopyError::Short { .. })), "{copied:?}");
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let bench = Rc::new(RefCell::new(three_months(root.path())));
    let lock = super::testing::lock_path(root.path());
    let (_staging, copied) = backup_with(root.path(), {
        let bench = Rc::clone(&bench);
        move |point| {
            if matches!(point, Point::Size(0)) {
                std::fs::remove_file(&lock).unwrap();
                let mut bench = bench.borrow_mut();
                bench.rows(vec![row(OPEN + 5, "e.example", 5)], OneIn::EVERY);
                assert_eq!(bench.flush(FEBRUARY + 2 * HOUR_MS + 1), Closed::Done);
            }
        }
    });
    assert!(matches!(copied, Err(CopyError::LockMoved)), "{copied:?}");
}

/// A part of the query log in the folder `folder`, with `records` in it. The connection stays
/// open, so the records wait in its `-wal` file.
fn part_with(folder: &Path, records: &[Redaction]) -> Part {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(folder, TREE, keep_out).unwrap();
    let out = tree.backups_out().unwrap().unwrap();
    let log = crate::part::Log {
        store: None,
        newest: None,
        made: None,
    };
    let mut part = Part::start(&tree, &out, log, OPEN).unwrap().part;
    for record in records {
        part.record(record).unwrap();
    }
    part
}

fn record(job: u64, who: &str, column: Column, at_ms: i64) -> Redaction {
    Redaction {
        job,
        request: 0,
        at_ms,
        column,
        rows: 3,
        who: who.to_owned(),
        deleted: None,
    }
}

/// The redactions of the target of a restore: every retained record of its part, those in its
/// `-wal` file too, each marked where a record of the same request is in the archive, two requests
/// of one asker in two jobs apart, and the job file of the target. With no part in the archive,
/// no record carries a mark, and the list says why. A part or a job file that does not read says
/// so.
#[test]
fn the_redactions_of_a_target_with_their_marks_and_its_job() {
    let target = tempfile::tempdir().unwrap();
    let archive = tempfile::tempdir().unwrap();
    let a = record(1, "a", Column::Client, OPEN);
    let again = record(2, "a", Column::Client, OPEN);
    let b = record(3, "b", Column::Name, OPEN + 1);
    let _archived = part_with(archive.path(), std::slice::from_ref(&a));
    let _live = part_with(target.path(), &[a.clone(), again.clone(), b.clone()]);
    let part = target.path().join(TREE).join("state.sqlite");
    assert!(target.path().join(TREE).join("state.sqlite-wal").exists());
    let staged = archive.path().join(TREE).join("state.sqlite");
    let job = target.path().join(TREE).join("redaction.pending");
    let found = target_redactions(&part, Some(&job), Some(&staged));
    assert_eq!(
        found.records.unwrap(),
        vec![
            (b.clone(), false),
            (again.clone(), false),
            (a.clone(), true)
        ]
    );
    assert_eq!(found.no_mark, None);
    assert!(matches!(found.job, Ok(None)));
    let found = target_redactions(&part, None, None);
    assert!(found.records.unwrap().iter().all(|(_, marked)| !marked));
    assert!(found.no_mark.is_some() && found.job.is_err());
    std::fs::write(&job, b"no job").unwrap();
    let found = target_redactions(&target.path().join("missing"), Some(&job), Some(&staged));
    assert!(found.records.is_err() && found.job.is_err());
}

/// A record of the target whose list of deleted files grew after the archive, as a second write of
/// the record after a cut adds to it, is still of the request of the archive: it takes its mark.
/// Break: mark by the whole record.
#[test]
fn a_record_whose_deleted_files_grew_keeps_its_mark() {
    let target = tempfile::tempdir().unwrap();
    let archive = tempfile::tempdir().unwrap();
    let a = record(1, "a", Column::Name, OPEN);
    let grown = Redaction {
        deleted: Some(vec!["log/2026/12/03/001.seg.new".to_owned()]),
        ..a.clone()
    };
    let _archived = part_with(archive.path(), std::slice::from_ref(&a));
    let _live = part_with(target.path(), std::slice::from_ref(&grown));
    let part = target.path().join(TREE).join("state.sqlite");
    let staged = archive.path().join(TREE).join("state.sqlite");
    let found = target_redactions(&part, None, Some(&staged));
    assert_eq!(found.records.unwrap(), vec![(grown, true)]);
}

/// A kind of each staged file of a backup, as a restore checks it.
#[test]
fn each_staged_file_of_a_backup_has_its_kind() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let _bench = store(root.path());
    let (_staging, copied) = backup(root.path());
    let kinds: Vec<Option<super::Kind>> = copied
        .files
        .iter()
        .map(|(path, _)| super::kind_of(path))
        .collect();
    assert!(kinds.contains(&Some(super::Kind::Month)));
    assert!(kinds.contains(&Some(super::Kind::Segment)));
    assert!(kinds.iter().all(Option::is_some));
}
