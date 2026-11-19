//! The old copy of the telemetry store after a change of place (task 17 of
//! `11-console-parity/04-logs-and-stats.md`, ADR-363): the look and its report, the end of the
//! pending record, and each failure of a read or a write around them. The server never deletes the
//! old copy, so each test checks that its bytes stay. The mount is a temporary directory with a fake
//! of its kind and figures, as for the tests of task 16. Each wait has an outer limit that only a
//! hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::mount::{Figures, fake};
use super::old_copy::{
    AtName, Facts, Gone, Looked, Moved, RuntimeRoot, Verdict, Watch, judge, look_now,
};
use super::place_file::{self, BootId, Cleanup, Recorded, Step, hook};
use super::place_file_start_tests::{
    OUTER, Roots, asked, directory, identity, named, recorded, roots, rows, started, tmpfs,
};
use super::placing::boot_for_tests;
use super::*;

const MIB: u64 = 1024 * 1024;
const BOOT: BootId = BootId::from_bytes([7; 16]);
const OTHER_BOOT: BootId = BootId::from_bytes([8; 16]);

/// Every byte of each file under `directory`, by name, to show that nothing there changed.
fn bytes_under(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    all.sort();
    all
}

/// The bytes of the files of the store in the state root.
fn store_bytes(state: &Path) -> Vec<(String, Vec<u8>)> {
    bytes_under(state)
        .into_iter()
        .filter(|(name, _)| name.starts_with("telemetry.sqlite"))
        .collect()
}

/// A store on the disk with a row, then a start in memory: the state root holds the old copy.
fn moved_to_memory(roots: &Roots) -> (Telemetry, Vec<(String, Vec<u8>)>) {
    let telemetry = started(asked(roots, Storage::Disk));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let kept = store_bytes(&roots.state);
    (started(asked(roots, Storage::Memory)), kept)
}

/// A store in memory with a row, then a start on the disk: the runtime root holds the old copy.
fn moved_to_disk(roots: &Roots) -> (Telemetry, PathBuf) {
    let telemetry = started(asked(roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let id = recorded(roots).place.id();
    (started(asked(roots, Storage::Disk)), directory(roots, id))
}

fn left(telemetry: &Telemetry) -> Left {
    match telemetry.store.old_copy() {
        Some(OldCopy::Left(left)) => left,
        other => panic!("{other:?}"),
    }
}

/// Delete the files that a report names, as a person does by hand after a check.
fn delete_by_hand(left: &Left) {
    for file in &left.files {
        let path = left.directory.join(&file.name);
        match std::fs::symlink_metadata(&path).unwrap().is_dir() {
            true => std::fs::remove_dir_all(path).unwrap(),
            false => std::fs::remove_file(path).unwrap(),
        }
    }
}

/// A state root at `runtime/telemetry-<id>/<below>`, or the directory of the id itself, with a
/// `telemetry.place` that names a store in memory in `telemetry-<id>`, as a start in memory writes
/// it, in the boot [`BOOT`]. Gives the roots and the directory of the id.
fn nested(below: Option<&str>) -> (Roots, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    let id = StoreId::from_bytes([0x5a; 16]);
    let old = runtime.join(id.directory_name());
    std::fs::create_dir(&old).unwrap();
    let state = match below {
        Some(below) => old.join(below),
        None => old.clone(),
    };
    std::fs::create_dir_all(&state).unwrap();
    let roots = Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    };
    let old = std::fs::canonicalize(old).unwrap();
    std::fs::write(old.join("telemetry.sqlite-old"), b"a file of the old copy").unwrap();
    boot_for_tests::set(&roots.state, Some(BOOT));
    place_file::write(
        &roots.state,
        &Recorded {
            place: Place::new(Root::Runtime, id),
            identity: identity(&old),
            boot: Some(BOOT),
            runtime_root: None,
            state_root: Some(identity(&roots.state)),
            cleanup: None,
        },
    )
    .unwrap();
    (roots, old)
}

/// Each case of the look, from its facts alone. Break: take another identity as `Left`, drop the
/// check of a place that overlaps, or end the record of a runtime root that moved.
#[test]
fn the_judgement_of_each_case() {
    let state = |any, overlaps| Facts::State { any, overlaps };
    assert_eq!(
        judge(&state(true, false)),
        Verdict::Left {
            boot_unknown: false
        }
    );
    assert_eq!(judge(&state(false, false)), Verdict::Gone(Gone::Missing));
    assert_eq!(judge(&state(true, true)), Verdict::Overlaps);
    // A record of version 1, with no runtime root: the rule of before.
    let runtime = |root, at_name, recorded_boot, boot| Facts::Runtime {
        root,
        at_name,
        recorded: (2, 9),
        recorded_root: None,
        recorded_boot,
        boot,
    };
    let on = RuntimeRoot::On((2, 1));
    let directory = |identity, empty, overlaps| AtName::Directory {
        identity,
        empty,
        overlaps,
    };
    let cases = [
        (
            runtime(on, AtName::Missing, Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, AtName::NotDirectory, Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::NotDirectory),
        ),
        (
            runtime(on, directory((2, 9), false, true), Some(BOOT), Some(BOOT)),
            Verdict::Overlaps,
        ),
        (
            runtime(on, directory((2, 8), false, false), Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::OtherIdentity),
        ),
        (
            runtime(
                on,
                directory((2, 9), false, false),
                Some(BOOT),
                Some(OTHER_BOOT),
            ),
            Verdict::Gone(Gone::Rebooted),
        ),
        (
            runtime(
                RuntimeRoot::Missing,
                AtName::Missing,
                Some(BOOT),
                Some(OTHER_BOOT),
            ),
            Verdict::Gone(Gone::Rebooted),
        ),
        (
            runtime(
                RuntimeRoot::Missing,
                AtName::Missing,
                Some(BOOT),
                Some(BOOT),
            ),
            Verdict::RootMoved(Moved::Missing),
        ),
        (
            runtime(
                RuntimeRoot::On((3, 1)),
                AtName::Missing,
                Some(BOOT),
                Some(BOOT),
            ),
            Verdict::RootMoved(Moved::OtherMount),
        ),
        (
            runtime(RuntimeRoot::On((3, 1)), AtName::Missing, None, Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, directory((2, 9), true, false), Some(BOOT), Some(BOOT)),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(on, directory((2, 9), false, false), Some(BOOT), Some(BOOT)),
            Verdict::Left {
                boot_unknown: false,
            },
        ),
        (
            runtime(on, directory((2, 9), false, false), None, Some(BOOT)),
            Verdict::Left { boot_unknown: true },
        ),
        (
            runtime(on, directory((2, 9), false, false), Some(BOOT), None),
            Verdict::Left { boot_unknown: true },
        ),
    ];
    for (facts, verdict) in cases {
        assert_eq!(judge(&facts), verdict, "{facts:?}");
    }
}

/// Each case of a record of version 2, which keeps the runtime root that held the copy (task 17d).
/// In the same boot, a root that is another directory keeps the record whatever is at the name,
/// before an overlap of what is there (review PI-P-001), while the directory of the record is
/// judged where it is found. The same root, or two names of it, judge as before, and a boot that is
/// not known on either side compares no root (review PI-P-004). Break: drop the check of the root,
/// so the first case ends the record; judge the overlap first, so the overlap of another directory
/// ends it; or judge the root first, so the directory of the record moved by hand is not reported.
#[test]
fn the_judgement_with_the_runtime_root_of_the_copy() {
    let held = (2, 1);
    let runtime = |root, at_name, recorded_boot, boot| Facts::Runtime {
        root: RuntimeRoot::On(root),
        at_name,
        recorded: (2, 9),
        recorded_root: Some(held),
        recorded_boot,
        boot,
    };
    let directory = |identity, empty, overlaps| AtName::Directory {
        identity,
        empty,
        overlaps,
    };
    let other = (2, 5);
    let same = Some(BOOT);
    let moved = Verdict::RootMoved(Moved::OtherDirectory);
    let left = |boot_unknown| Verdict::Left { boot_unknown };
    let cases = [
        // Another directory on the same mount, at the path or at another path.
        (runtime(other, AtName::Missing, same, same), moved),
        (runtime(other, AtName::NotDirectory, same, same), moved),
        (
            runtime(other, directory((2, 8), false, false), same, same),
            moved,
        ),
        (
            runtime(other, directory((2, 8), true, false), same, same),
            moved,
        ),
        (
            runtime(other, directory((2, 8), false, true), same, same),
            moved,
        ),
        // The directory of the record, under another root, is where the look finds it.
        (
            runtime(other, directory((2, 9), false, false), same, same),
            left(false),
        ),
        (
            runtime(other, directory((2, 9), true, false), same, same),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(other, directory((2, 9), false, true), same, same),
            Verdict::Overlaps,
        ),
        // The root of the record, as each name of it gives it: the rule of before.
        (
            runtime(held, AtName::Missing, same, same),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(held, directory((2, 8), false, false), same, same),
            Verdict::Gone(Gone::OtherIdentity),
        ),
        (
            runtime(held, directory((2, 8), false, true), same, same),
            Verdict::Overlaps,
        ),
        (
            runtime(held, directory((2, 9), false, false), same, same),
            left(false),
        ),
        // Another mount and a reboot come first, as before.
        (
            runtime((3, 1), AtName::Missing, same, same),
            Verdict::RootMoved(Moved::OtherMount),
        ),
        (
            runtime(other, AtName::Missing, same, Some(OTHER_BOOT)),
            Verdict::Gone(Gone::Rebooted),
        ),
        // A boot not known on either side, or on both: no root is compared.
        (
            runtime(other, AtName::Missing, None, same),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(other, AtName::Missing, same, None),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(other, AtName::Missing, None, None),
            Verdict::Gone(Gone::Missing),
        ),
        (
            runtime(other, directory((2, 9), false, false), None, None),
            left(true),
        ),
    ];
    for (facts, verdict) in cases {
        assert_eq!(judge(&facts), verdict, "{facts:?}");
    }
}

/// The report names the directory as an absolute path, so it names the same directory from any
/// working directory, also for a root given as a relative path (reviews PC-X-002 and PC-A-006).
/// Break: report the path as given.
#[test]
fn the_report_names_an_absolute_directory() {
    let watch = Watch {
        state_root: PathBuf::from("no/such/state"),
        runtime_root: PathBuf::from("no/such/run"),
        recorded: Recorded {
            place: Place::new(Root::Runtime, StoreId::from_bytes([1; 16])),
            identity: (1, 1),
            boot: Some(BOOT),
            runtime_root: None,
            state_root: None,
            cleanup: Some(Cleanup {
                place: Place::new(Root::State, StoreId::from_bytes([1; 16])),
                identity: (1, 2),
                boot: Some(BOOT),
                runtime_root: None,
            }),
        },
        running: None,
    };
    match watch.look() {
        Looked::Unread {
            directory: Some(directory),
            ..
        } => {
            assert!(directory.is_absolute(), "{directory:?}");
            assert!(directory.ends_with("no/such/state"), "{directory:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// A person deletes the files that the report names, in a state root whose path has a space and a
/// `'`, which the report keeps as they are. The next start finds the copy gone, ends the record,
/// and keeps the rows of the store that runs. Break: keep the record of a copy that is gone.
#[test]
fn a_copy_deleted_by_hand_ends_the_record_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("st ate'x");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    let roots = Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    };
    let _fake = tmpfs(&roots);
    let (telemetry, _) = moved_to_memory(&roots);
    telemetry.log.record(named(2_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    let left = left(&telemetry);
    assert_eq!(left.directory, roots.state);
    drop(telemetry);
    delete_by_hand(&left);
    assert!(store_bytes(&roots.state).is_empty());

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    assert_eq!(rows(&telemetry.store, 1), 1);
}

/// The look counts only the names of the store in the state root, with the leftovers of a
/// rewrite of it, which the start no longer sweeps at an old place: a neighbour is never listed,
/// and every file stays byte for byte. Break: list the names by a wider prefix.
#[test]
fn only_the_names_of_the_store_are_reported() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let neighbours = [
        "control.sqlite",
        "telemetry.sqlite.bak",
        "telemetry.sqlite-other",
        "telemetry.sqlite.rewrites",
    ];
    for name in neighbours {
        std::fs::write(roots.state.join(name), name.as_bytes()).unwrap();
    }
    let (telemetry, _) = moved_to_memory(&roots);
    drop(telemetry);
    for name in [
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-aside-1-2-3-x",
    ] {
        std::fs::write(roots.state.join(name), name.as_bytes()).unwrap();
    }
    let kept = store_bytes(&roots.state);
    let telemetry = started(asked(&roots, Storage::Memory));
    let left = left(&telemetry);
    let names: Vec<&str> = left.files.iter().map(|file| file.name.as_str()).collect();
    assert!(names.contains(&"telemetry.sqlite"), "{names:?}");
    assert!(names.contains(&"telemetry.sqlite.rewrite"), "{names:?}");
    assert!(
        names.contains(&"telemetry.sqlite.rewrite-aside-1-2-3-x"),
        "{names:?}"
    );
    for name in neighbours {
        assert!(!names.contains(&name), "{names:?}");
    }
    drop(telemetry);
    assert_eq!(store_bytes(&roots.state), kept);
    for name in neighbours {
        assert_eq!(
            std::fs::read(roots.state.join(name)).unwrap(),
            name.as_bytes()
        );
    }
}

/// A name of the store that does not read in the state root is no absent name: the report is
/// `Unread`, and the record stays. Once it reads, the copy is reported again (reviews PC-X-004 and
/// PC-A-007). Break: take any error as an absent name.
#[test]
fn a_name_that_does_not_read_keeps_the_record() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (telemetry, kept) = moved_to_memory(&roots);
    drop(telemetry);
    let main = roots.state.join(FILE);
    super::old_copy::hook::fail_read(&main);
    let telemetry = started(asked(&roots, Storage::Memory));
    let report = telemetry.store.old_copy();
    super::old_copy::hook::clear(&main);
    assert!(
        matches!(&report, Some(OldCopy::Unread { directory: Some(directory), .. })
            if *directory == roots.state),
        "{report:?}"
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))));
    drop(telemetry);
    assert_eq!(store_bytes(&roots.state), kept);
}

/// An old directory in memory that holds the state root, and one that sits inside it: the look
/// reports neither, the record ends, and every file stays (reviews PC-X-001 and PC-A-005). Break:
/// compare only the identities of the two directories.
#[test]
fn an_old_place_around_or_inside_the_state_root_is_never_reported() {
    let (roots, old) = nested(Some("state"));
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    drop(telemetry);
    assert_eq!(
        std::fs::read(old.join("telemetry.sqlite-old")).unwrap(),
        b"a file of the old copy"
    );

    let roots = self::roots();
    let runtime = roots.state.join("run");
    std::fs::create_dir(&runtime).unwrap();
    let roots = Roots {
        runtime: std::fs::canonicalize(runtime).unwrap(),
        ..roots
    };
    let _fake = tmpfs(&roots);
    let (telemetry, old) = moved_to_disk(&roots);
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    drop(telemetry);
    assert!(old.join(FILE).exists());
}

/// A new place that fails reports nothing new: a mount that is no tmpfs turns telemetry off before
/// the record, which stays as it was, and the old store stays byte for byte. On the way back, a
/// store on the disk that does not open leaves the record and the store in memory as they were.
/// Break: look and end the record before the open.
#[test]
fn a_new_place_that_fails_reports_nothing_and_keeps_the_record() {
    let roots = roots();
    let telemetry = started(asked(&roots, Storage::Disk));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    let kept = store_bytes(&roots.state);
    let _not_memory = fake::give(
        &roots.runtime,
        Some(0xEF53),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    );
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.old_copy(), None);
    drop(telemetry);
    drop(_not_memory);
    assert_eq!(recorded(&roots), before);
    assert_eq!(store_bytes(&roots.state), kept);

    let roots = self::roots();
    let _fake = tmpfs(&roots);
    let telemetry = started(asked(&roots, Storage::Memory));
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    drop(telemetry);
    let before = recorded(&roots);
    let in_memory = bytes_under(&directory(&roots, before.place.id()));
    std::fs::create_dir(roots.state.join(FILE)).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.old_copy(), None);
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert_eq!(
        bytes_under(&directory(&roots, before.place.id())),
        in_memory
    );
}

/// One directory for both places, after a real open (review PC-P-008): the state root is
/// `RUNTIME_ROOT/telemetry-<id>` itself, so after a change to the disk the old place is the
/// directory that runs. No report, the record ends, and every row stays. Break: drop the check of
/// the directory that runs.
#[test]
fn the_directory_that_runs_is_never_reported() {
    let (roots, _) = nested(None);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    telemetry.log.record(named(1_000));
    assert_eq!(rows(&telemetry.store, 1), 1);
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    drop(telemetry);
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(rows(&telemetry.store, 1), 1);
}

/// A runtime root that is missing in the same boot keeps the record: the copy can still be at the
/// old path, which the server no longer finds (review PC-A-008). Break: take a missing runtime
/// root as a copy that is gone.
///
/// Then a new runtime root on the same mount, at the path of the one that was renamed aside, in one
/// boot: it is another directory than the root that held the copy, so the record stays, with the
/// reason, and the copy aside keeps its bytes (review PC-Y-002, task 17d, which turned round the
/// limit that this test held before). Break: drop the runtime root from the record or from the
/// look, and the record ends.
#[test]
fn a_missing_runtime_root_keeps_the_record() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, Some(BOOT));
    let (telemetry, _) = moved_to_disk(&roots);
    drop(telemetry);
    let aside = roots._dir.path().join("run-aside");
    std::fs::rename(&roots.runtime, &aside).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    let report = telemetry.store.old_copy();
    assert!(
        matches!(&report, Some(OldCopy::Unread { problem, .. }) if problem.contains("missing")),
        "{report:?}"
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);
    let copy = aside.join(recorded(&roots).place.id().directory_name());
    let kept = bytes_under(&copy);
    std::fs::create_dir(&roots.runtime).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    let report = telemetry.store.old_copy();
    assert!(
        matches!(&report, Some(OldCopy::Unread { problem, .. })
            if problem.contains("another directory than the one that held the copy")),
        "{report:?}"
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(telemetry);
    assert_eq!(bytes_under(&copy), kept);
}

/// A state root that holds the directory of the store that runs: the runtime root sits inside the
/// state root, and the store moves from the disk to memory. The old place is the state root, which
/// holds the store in memory, so the look reports nothing there, the record ends, and the old
/// files stay byte for byte (review PC-Y-001). Break: compare only the identities of the state
/// root and of the directory that runs.
#[test]
fn a_state_root_that_holds_the_store_that_runs_is_never_reported() {
    let roots = roots();
    let runtime = roots.state.join("run");
    std::fs::create_dir(&runtime).unwrap();
    let roots = Roots {
        runtime: std::fs::canonicalize(runtime).unwrap(),
        ..roots
    };
    let _fake = tmpfs(&roots);
    let (telemetry, kept) = moved_to_memory(&roots);
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
    drop(telemetry);
    assert_eq!(store_bytes(&roots.state), kept);
}

/// A boot that is not known, at two starts in a row: the copy is reported with the caveat, the
/// record keeps its unknown boot, and a deletion by hand then ends it (review PC-P-006). Break:
/// write the boot of the start into the record.
#[test]
fn a_boot_that_is_not_known_is_reported_with_its_caveat() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    boot_for_tests::set(&roots.state, None);
    let (telemetry, old) = moved_to_disk(&roots);
    assert!(left(&telemetry).boot_unknown);
    drop(telemetry);
    boot_for_tests::set(&roots.state, Some(BOOT));
    for _ in 0..2 {
        let telemetry = started(asked(&roots, Storage::Disk));
        assert!(left(&telemetry).boot_unknown);
        assert_eq!(recorded(&roots).cleanup.unwrap().boot, None);
    }
    std::fs::remove_dir_all(&old).unwrap();
    let telemetry = started(asked(&roots, Storage::Disk));
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
}

/// A link, and another directory, at the old name: the old directory went, so no report, and the
/// record ends. What has the name stays as it is. Break: follow the link.
#[test]
fn a_link_or_another_directory_at_the_old_name_is_no_old_copy() {
    for what in ["a link", "another directory"] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let (telemetry, old) = moved_to_disk(&roots);
        assert!(matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))));
        drop(telemetry);
        let aside = roots.runtime.join("aside");
        std::fs::rename(&old, &aside).unwrap();
        let kept = bytes_under(&aside);
        match what {
            "a link" => std::os::unix::fs::symlink(&aside, &old).unwrap(),
            _ => {
                std::fs::create_dir(&old).unwrap();
                std::fs::write(old.join("note"), b"a person's").unwrap();
            }
        }
        let telemetry = started(asked(&roots, Storage::Disk));
        assert_eq!(telemetry.store.old_copy(), None, "{what}");
        assert_eq!(recorded(&roots).cleanup, None, "{what}");
        drop(telemetry);
        assert_eq!(bytes_under(&aside), kept, "{what}");
        if what == "another directory" {
            assert_eq!(std::fs::read(old.join("note")).unwrap(), b"a person's");
        }
    }
}

/// A step 5 that fails before its rename: the log is off at that start, since the file does not
/// name the store that opened (task 18b, review PB-R-001), the file keeps the old record, and the
/// next start takes the same change and reports the copy. A sync of step 5 that fails: the log is
/// off too, the file holds the new record, this start reports the copy already, and the next start
/// reads it, reports the copy before its open, and runs. Breaks: end the record from a write that
/// failed; drop the look of a start whose record failed after its rename.
#[test]
fn a_step_five_that_fails_keeps_the_log_off_and_the_next_start_reports_the_copy() {
    for (step, renamed) in [(Step::BeforeRename, false), (Step::SyncDirectory, true)] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let telemetry = started(asked(&roots, Storage::Disk));
        telemetry.log.record(named(1_000));
        assert_eq!(rows(&telemetry.store, 1), 1);
        drop(telemetry);
        let before = recorded(&roots);
        let kept = store_bytes(&roots.state);
        hook::arm(&roots.state, step, hook::Outcome::Fail);
        let telemetry = started(asked(&roots, Storage::Memory));
        assert!(
            matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
            "{step:?}: {:?}",
            telemetry.store.off()
        );
        match renamed {
            false => assert_eq!(recorded(&roots), before),
            true => assert_eq!(recorded(&roots).place.root(), Root::Runtime),
        }
        // Where the rename took, the file holds the pending record of the disk, and this start,
        // with its log off, still reports the copy there, before any restart (review PB-X-102).
        // Where it did not, the file is as it was, and records no change to report.
        assert_eq!(
            matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))),
            renamed,
            "{step:?}: {:?}",
            telemetry.store.old_copy()
        );
        drop(telemetry);
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{step:?}");
        assert!(
            matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))),
            "{step:?}"
        );
        let after = recorded(&roots);
        assert_eq!(after.place.root(), Root::Runtime);
        assert_eq!(after.cleanup.unwrap().place.root(), Root::State);
        drop(telemetry);
        assert_eq!(store_bytes(&roots.state), kept, "{step:?}");
    }
}

/// A step 7 that fails, before its rename and after it: the copy is gone, so the report is too,
/// and the end is owed. The next look, with no restart, ends the record and makes it durable
/// (reviews PC-X-005 and PC-A-004). Break: drop the watch once the copy is gone.
#[test]
fn a_step_seven_that_fails_is_tried_again_while_the_server_runs() {
    for step in [Step::BeforeRename, Step::SyncDirectory] {
        let roots = roots();
        let _fake = tmpfs(&roots);
        let (telemetry, _) = moved_to_memory(&roots);
        delete_by_hand(&left(&telemetry));
        hook::arm(&roots.state, step, hook::Outcome::Fail);
        assert!(look_now::ask_and_wait(&roots.state, OUTER), "{step:?}");
        assert_eq!(telemetry.store.old_copy(), None, "{step:?}");
        let first = recorded(&roots).cleanup.is_none();
        assert_eq!(first, step == Step::SyncDirectory, "{step:?}");
        assert!(look_now::ask_and_wait(&roots.state, OUTER), "{step:?}");
        assert_eq!(recorded(&roots).cleanup, None, "{step:?}");
        // No look is owed any more.
        assert!(
            telemetry.store.stage.watching.lock().unwrap().is_none(),
            "{step:?}"
        );
        drop(telemetry);
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.old_copy(), None, "{step:?}");
        assert_eq!(recorded(&roots).cleanup, None, "{step:?}");
    }
}

/// While the server runs: a person deletes the copy, and the next look ends the report and the
/// record, with no restart. A look that finds the same report keeps it, and gives no second
/// warning. Break: look only at the start, or warn at each look.
#[test]
fn a_look_while_the_server_runs_ends_the_record() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (telemetry, old) = moved_to_disk(&roots);
    let report = telemetry.store.old_copy();
    assert_eq!(look_now::warnings(&old), 1);
    assert!(look_now::ask_and_wait(&roots.state, OUTER));
    assert_eq!(telemetry.store.old_copy(), report);
    assert_eq!(look_now::warnings(&old), 1);
    assert!(recorded(&roots).cleanup.is_some());
    std::fs::remove_dir_all(&old).unwrap();
    assert!(look_now::ask_and_wait(&roots.state, OUTER));
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
}

/// A start whose store does not open still reports the copy that the file records, from its look
/// before the open, and ends no record: only a look after the open does. While the log is off,
/// the look goes on, and the report ends once a person deletes the copy. Once the store opens
/// again, the record ends. Break: end the record from the look before the open, or stop looking
/// while the log is off.
#[test]
fn a_start_whose_store_does_not_open_still_reports_the_copy() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (telemetry, kept) = moved_to_memory(&roots);
    let report = telemetry.store.old_copy();
    assert!(matches!(report, Some(OldCopy::Left(_))));
    let report_left = left(&telemetry);
    drop(telemetry);
    let before = recorded(&roots);
    let store = directory(&roots, before.place.id());
    let aside = roots.runtime.join("aside");
    std::fs::rename(&store, &aside).unwrap();
    std::fs::write(&store, b"no directory").unwrap();

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.old_copy(), report);
    drop(telemetry);
    assert_eq!(recorded(&roots), before);
    assert_eq!(store_bytes(&roots.state), kept);

    // While the log is off, the look goes on once a minute (review PC-X-006).
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert_eq!(telemetry.store.old_copy(), report);
    delete_by_hand(&report_left);
    assert!(look_now::ask_and_wait(&roots.state, OUTER));
    assert_eq!(telemetry.store.old_copy(), None);
    drop(telemetry);
    assert_eq!(recorded(&roots), before);

    std::fs::remove_file(&store).unwrap();
    std::fs::rename(&aside, &store).unwrap();
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.old_copy(), None);
    assert_eq!(recorded(&roots).cleanup, None);
}

/// The start sweeps the leftovers of a rewrite of the query log only at its effective place: with
/// `telemetry.place` naming the runtime root, those of the state root are part of the old copy, and
/// stay byte for byte. With it naming the state root, the sweep deletes the copy of a rewrite
/// there (review PC-X-008). Break: sweep the query log whatever the place.
#[test]
fn the_start_sweeps_no_rewrite_leftover_of_an_old_copy() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (telemetry, _) = moved_to_memory(&roots);
    drop(telemetry);
    let copy = roots.state.join("telemetry.sqlite.rewrite");
    std::fs::write(&copy, b"a copy of a rewrite").unwrap();
    let kept = store_bytes(&roots.state);
    crate::rewrite::sweep_all(&roots.state).unwrap();
    assert_eq!(store_bytes(&roots.state), kept);

    let roots = self::roots();
    drop(started(asked(&roots, Storage::Disk)));
    let copy = roots.state.join("telemetry.sqlite.rewrite");
    std::fs::write(&copy, b"a copy of a rewrite").unwrap();
    crate::rewrite::sweep_all(&roots.state).unwrap();
    assert!(!copy.exists());
}

/// A store that moved from the disk to memory keeps the disk copy as its pending record. After a
/// reboot, the record of the new boot of the store in memory fails before its rename: the log is
/// off with `PlaceUnrecorded`, the file is as it was, and the report of the disk copy that the look
/// before the open took stays, as does its watch: a look while the log is off still reports it
/// (review PB-Y-001). Break: clear the report where a failed record brings no watch.
#[test]
fn a_record_that_fails_before_its_rename_keeps_the_report_of_the_copy() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (telemetry, kept) = moved_to_memory(&roots);
    assert!(matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))));
    drop(telemetry);
    let before = recorded(&roots);
    assert_eq!(before.cleanup.unwrap().place.root(), Root::State);
    boot_for_tests::set(&roots.state, Some(OTHER_BOOT));
    hook::arm(&roots.state, Step::BeforeRename, hook::Outcome::Fail);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert!(
        matches!(telemetry.store.off(), Some(Off::PlaceUnrecorded { .. })),
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(recorded(&roots), before);
    assert!(
        matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))),
        "{:?}",
        telemetry.store.old_copy()
    );
    assert!(look_now::ask_and_wait(&roots.state, OUTER));
    assert!(
        matches!(telemetry.store.old_copy(), Some(OldCopy::Left(_))),
        "{:?}",
        telemetry.store.old_copy()
    );
    drop(telemetry);
    assert_eq!(store_bytes(&roots.state), kept);
}
