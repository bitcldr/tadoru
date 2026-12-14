//! The room of `set-aside/` at the start of a run: a folder whose list fails is charged the most
//! that it may hold, and a folder past its bound, as after a lower bound of the log, loses its
//! oldest files down to the bound. A file that does not go is passed over, and a backup that holds
//! the lock makes the writer try again. In each case the log takes rows, and the health says what
//! the start did.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::testing::{NOW, Run, free, send, taken};
use crate::durable::Tree;
use crate::retention::{AsideRoom, Policy, UNLISTED};
use crate::segment::{SET_ASIDE, set_aside_bytes};

const MIB: u64 = 1 << 20;

/// The bound of the log of the runs here, with room for many segments of rows.
const LIMIT: u64 = 64 * MIB;

/// The policy of the runs here: a target of three quarters of the bound.
const POLICY: Policy = Policy {
    limit: LIMIT,
    target: LIMIT / 4 * 3,
    max_segments: 64,
};

/// A file of `bytes` at `path`, with its folders.
fn file(path: &Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![3_u8; bytes]).unwrap();
}

/// Start `run` with [`POLICY`], record 5 rows and wait until they are on the disk.
fn start_and_write(run: &mut Run) {
    run.policy = Some(POLICY);
    run.start(free());
    run.until_started();
    assert_eq!(run.flow().health().writes_stopped, None);
    send(run, 0, 5, NOW + 1);
    taken(run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
}

/// The account of `run` charges the bound of `set-aside/` in place of its files, `files`, and
/// holds the log within its bound.
fn charged_the_bound(run: &Run, files: &[&str], why: &str) {
    let bound = set_aside_bytes(LIMIT);
    let room = run.flow().health().set_aside_room;
    match &room {
        Some(AsideRoom::Unlisted { charged, .. }) => assert_eq!(*charged, bound, "{why}"),
        other => panic!("{why}: {other:?}"),
    }
    let account = run.account.as_ref().unwrap();
    assert!(account.generation(UNLISTED).is_some(), "{why}");
    for file in files {
        assert_eq!(account.generation(file), None, "{why}: {file}");
    }
    let usage = account.usage();
    assert!(usage.bytes >= bound, "{why}: {usage:?}");
    assert!(usage.bytes <= LIMIT, "{why}: {usage:?}");
}

/// The bind of a tree whose `set-aside/` does not list gives an account.
fn binds(run: &Run, why: &str) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let bound = crate::retention::bind(&tree, POLICY);
    assert!(bound.is_ok(), "{why}: the bind refused: {bound:?}");
}

/// A `set-aside/` that is a link to a folder, and one that holds a folder that no read opens beside
/// a file of 2 MiB: the list of each fails, the bind gives an account that charges the most that
/// the folder may hold in place of its files, and the run takes rows. The health says so. Breaks:
/// no charge for a folder whose list fails; every list error fails the bind.
#[test]
fn a_set_aside_that_does_not_list_is_charged_its_bound_and_the_log_takes_rows() {
    // A link in place of the folder.
    let mut run = Run::new();
    let elsewhere = run.root.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    file(&elsewhere.join("f"), 4096);
    std::fs::create_dir_all(run.telemetry()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, run.telemetry().join(SET_ASIDE)).unwrap();
    binds(&run, "a link");
    start_and_write(&mut run);
    charged_the_bound(&run, &["set-aside/f"], "a link");
    assert!(run.stop());
    if rustix::process::geteuid().is_root() {
        return;
    }
    // A folder that no read opens, beside a file of 2 MiB.
    let mut run = Run::new();
    let aside = run.telemetry().join(SET_ASIDE);
    let beside = "log-2026-12-01-001.seg.damaged-20261201T101500Z";
    file(&aside.join(beside), 2 << 20);
    let shut = aside.join("shut");
    std::fs::create_dir_all(&shut).unwrap();
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
    binds(&run, "a folder that no read opens");
    start_and_write(&mut run);
    charged_the_bound(
        &run,
        &[&format!("{SET_ASIDE}/{beside}")],
        "a folder that no read opens",
    );
    assert!(run.stop());
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A `set-aside/` of four files of 3 MiB, 12 MiB, past the bound of 8 MiB of a log of 64 MiB: the
/// start deletes the two oldest, by the time of their set aside, down to the bound. The health
/// names them, the log takes rows, and the account holds the log within its target. Breaks: charge
/// every file in full and delete none; charge the bound and delete none.
#[test]
fn a_set_aside_past_its_bound_loses_its_oldest_files_down_to_the_bound() {
    let mut run = Run::new();
    let aside = run.telemetry().join(SET_ASIDE);
    let names: Vec<String> = (1..=4)
        .map(|day| format!("log-2026-12-0{day}-001.seg.damaged-2026120{day}T101500Z"))
        .collect();
    for name in &names {
        file(&aside.join(name), 3 << 20);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    start_and_write(&mut run);
    let bound = set_aside_bytes(LIMIT);
    match run.flow().health().set_aside_room {
        Some(AsideRoom::Trimmed {
            held,
            left,
            bound: given,
            deleted,
            failed,
            busy,
        }) => {
            assert!(held >= 12 << 20, "{held}");
            assert!(left <= bound, "{left}");
            assert_eq!((given, failed, busy), (bound, Vec::new(), false));
            let paths: Vec<String> = names[..2]
                .iter()
                .map(|name| format!("{SET_ASIDE}/{name}"))
                .collect();
            assert_eq!(deleted, paths);
        }
        other => panic!("{other:?}"),
    }
    for (at, name) in names.iter().enumerate() {
        assert_eq!(aside.join(name).exists(), at >= 2, "{name}");
    }
    let account = run.account.as_ref().unwrap();
    for (at, name) in names.iter().enumerate() {
        let path = format!("{SET_ASIDE}/{name}");
        assert_eq!(account.generation(&path).is_some(), at >= 2, "{path}");
    }
    let usage = account.usage();
    let left: u64 = names[2..]
        .iter()
        .map(|name| {
            let stat = rustix::fs::stat(aside.join(name)).unwrap();
            crate::retention::blocks(&stat)
        })
        .sum();
    assert!(left <= bound, "{left}");
    assert!(usage.bytes >= left, "{usage:?}");
    assert!(usage.bytes <= POLICY.target, "{usage:?}");
}

/// The trim of `set-aside/` under [`POLICY`]: the paths of the files of `names`, made oldest
/// first, of 3 MiB each, at `aside`.
fn aside_files(aside: &Path, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|name| {
            file(&aside.join(name), 3 << 20);
            std::thread::sleep(std::time::Duration::from_millis(20));
            format!("{SET_ASIDE}/{name}")
        })
        .collect()
}

/// The oldest file of a `set-aside/` past its bound has a name that the layer refuses, "a b": its
/// delete fails, and the trim goes on to the next oldest files down to the bound. The health names
/// the file that stayed, and the account charges it with the rest. Break: a delete that fails ends
/// the trim.
#[test]
fn a_file_of_set_aside_that_does_not_go_is_passed_over() {
    let mut run = Run::new();
    let aside = run.telemetry().join(SET_ASIDE);
    let paths = aside_files(&aside, &["a b", "x-1", "x-2", "x-3", "x-4"]);
    start_and_write(&mut run);
    match run.flow().health().set_aside_room {
        Some(AsideRoom::Trimmed {
            left,
            bound,
            deleted,
            failed,
            busy,
            ..
        }) => {
            assert!(left <= bound, "{left}");
            assert_eq!(failed, &paths[..1]);
            assert_eq!(deleted, &paths[1..4]);
            assert!(!busy);
        }
        other => panic!("{other:?}"),
    }
    let account = run.account.as_ref().unwrap();
    for (at, path) in paths.iter().enumerate() {
        let stays = at == 0 || at == 4;
        assert_eq!(run.telemetry().join(path).exists(), stays, "{path}");
        assert_eq!(account.generation(path).is_some(), stays, "{path}");
    }
}

/// A `set-aside/` of 18 MiB, past the whole bound of a log of 12 MiB, and a backup that holds the
/// lock at the start: nothing goes, the health says that the lock was busy, and the start waits
/// for room. Once the backup ends, the wait for room tries the trim again, deletes the oldest
/// files down to the bound, and the run starts and takes rows. Breaks: no try again; a busy lock
/// reads as a trim that ran.
#[test]
fn a_trim_that_a_backup_holds_off_goes_again_in_the_wait_for_room() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut run = Run::new();
    let aside = run.telemetry().join(SET_ASIDE);
    let paths = aside_files(&aside, &["x-1", "x-2", "x-3", "x-4", "x-5", "x-6"]);
    let limit = 12 * MIB;
    run.policy = Some(Policy {
        limit,
        target: limit,
        max_segments: 64,
    });
    run.size_bound = 2 * MIB;
    let held = Arc::new(AtomicBool::new(true));
    run.start(super::testing::switch(Arc::clone(&held)));
    run.until("the note of the trim", |flow| {
        flow.health().set_aside_room.is_some()
    });
    let first = run.flow().health().set_aside_room;
    assert!(
        matches!(&first, Some(AsideRoom::Trimmed { busy: true, deleted, left, .. })
            if deleted.is_empty() && *left > limit),
        "{first:?}"
    );
    assert!(run.flow().health().starting);
    held.store(false, Ordering::Release);
    // The start tries again each minute of the clock at most.
    for _ in 0..60 {
        if !run.flow().health().starting {
            break;
        }
        run.step(std::time::Duration::from_secs(10));
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    run.until("the start after the trim", |flow| !flow.health().starting);
    let bound = set_aside_bytes(limit);
    match run.flow().health().set_aside_room {
        Some(AsideRoom::Trimmed {
            left,
            deleted,
            busy,
            ..
        }) => {
            assert!(!busy);
            assert!(left <= bound, "{left}");
            assert_eq!(deleted, &paths[..deleted.len()]);
        }
        other => panic!("{other:?}"),
    }
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
}
