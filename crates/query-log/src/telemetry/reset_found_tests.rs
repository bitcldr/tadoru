//! A start that finds the marker of a reset tells the store of before from its replacement (task
//! 19c of `11-console-parity/04-logs-and-stats.md`, reviews SR-A-019, QP-P-001, QP-X-001 and
//! QP-A-001). The mount is a temporary directory with a fake of its kind and figures, as in
//! `reset_tests.rs`. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::gate::{Gate, Point};
use super::reset::{self, MARKER};
use super::reset_tests::{
    Roots, asked, directory, old_log, retention, roots, rows_in, started, tmpfs, version_of,
};
use super::*;

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;

fn reason() -> Emptied {
    Emptied::Room {
        migration: 10,
        needed: 20 * MIB,
        free: 9 * MIB,
    }
}

/// The text of a marker of version 1, which a build of task 16e wrote.
fn marker_of_version_1() -> &'static str {
    "version = 1\nmigration = 10\nneeded = 20971520\nfree = 9437184\ncomplete = true\n"
}

/// A store of `rows` rows of the schema before migration 10, in the directory of a store in memory,
/// with the marker `begin` writes: the state that a stop or a crash leaves before the first
/// removal.
fn marked(rows: i64) -> (Roots, mount::fake::Given, PathBuf) {
    let roots = roots();
    let fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, rows);
    let placed = mount::settle(&asked(&roots, Storage::Memory)).unwrap();
    reset::begin(placed.file.held().unwrap(), reason()).unwrap();
    drop(placed);
    (roots, fake, dir)
}

/// SR-A-019: a stop that gave up after the marker and before the first removal leaves the whole
/// store. The next start, whose room now holds the copy, keeps its rows, gives no reason of a
/// store started empty, and leaves no marker. Break: finish every reset that a marker names.
#[test]
fn a_marker_beside_the_whole_store_keeps_the_rows_where_they_fit_now() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    let gate = Gate::hold(&dir, Point::BeforeReset).unwrap();
    let mut first = TelemetryStore::start_unplaced(retention());
    first.writer.place(asked(&roots, Storage::Memory));
    assert!(gate.reached(OUTER));
    let stage = Arc::clone(&first.store.stage);
    drop(first);
    drop(gate);
    let began = Instant::now();
    while stage.now() == Lifecycle::Opening {
        assert!(began.elapsed() < OUTER, "the stop never ended the open");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(dir.join(MARKER).exists());
    assert_eq!(rows_in(&dir.join(FILE)), 60_000);

    // A room that holds the copy now.
    let telemetry = started(Asked {
        room: Room::new(256).unwrap(),
        ..asked(&roots, Storage::Memory)
    });
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.emptied(), None);
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 60_000);
    assert_eq!(version_of(&telemetry.store), MIGRATIONS.len() as u32);
    assert!(!dir.join(MARKER).exists());
}

/// The same state, at a start whose room still does not hold the copy: the start measures it
/// again, and begins a reset of its own, with the figures that it measured. Break: keep the store
/// that does not fit.
#[test]
fn a_marker_beside_a_store_that_still_does_not_fit_resets_it() {
    let (roots, _fake, dir) = marked(60_000);
    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert!(matches!(
        telemetry.store.emptied(),
        Some(Emptied::Room { migration: 10, .. })
    ));
    assert_ne!(
        telemetry.store.emptied(),
        Some(reason()),
        "the figures are new"
    );
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
    assert!(!dir.join(MARKER).exists());
}

/// QP-P-001: each state that a crash leaves after the first removal, and a replacement in each
/// state of its making. Each start finishes the reset: the store opens empty at the last version,
/// with the reason of the marker, and no marker. Break: read a main file beside a marker as the
/// store of before.
#[test]
fn a_crash_after_the_first_removal_or_in_the_replacement_finishes_the_reset() {
    let states = [
        "between the removals",
        "after the removals",
        "after the second marker",
        "an empty replacement",
        "a replacement half migrated",
        "a replacement migrated",
    ];
    for state in states {
        let (roots, _fake, dir) = marked(100);
        let held_marker = |removed: bool| {
            let placed = mount::settle(&asked(&roots, Storage::Memory)).unwrap();
            let held = placed.file.held().unwrap();
            match removed {
                true => reset::mark_removed(held, reason()).unwrap(),
                false => reset::begin(held, reason()).unwrap(),
            }
        };
        std::fs::remove_file(dir.join(FILE)).unwrap();
        match state {
            "between the removals" => {
                std::fs::write(dir.join("telemetry.sqlite-wal"), b"left").unwrap();
            }
            "after the removals" => {}
            "after the second marker" => held_marker(true),
            "an empty replacement" => {
                held_marker(true);
                std::fs::write(dir.join(FILE), b"").unwrap();
            }
            "a replacement half migrated" => {
                held_marker(true);
                crate::open::open(&dir.join(FILE), Durability::Relaxed, &MIGRATIONS[..12]).unwrap();
            }
            "a replacement migrated" => {
                held_marker(true);
                crate::open::open(&dir.join(FILE), Durability::Relaxed, MIGRATIONS).unwrap();
            }
            _ => panic!("{state}"),
        }
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{state}");
        assert_eq!(telemetry.store.emptied(), Some(reason()), "{state}");
        assert_eq!(
            telemetry.store.reader().unwrap().count().unwrap(),
            0,
            "{state}"
        );
        assert_eq!(
            version_of(&telemetry.store),
            MIGRATIONS.len() as u32,
            "{state}"
        );
        assert!(!dir.join(MARKER).exists(), "{state}");
    }
}

/// A marker of version 1, or one that does not read, beside a main file cannot tell the store of
/// before from its replacement: the start finishes the reset, with the reason that it can read.
/// Break: read such a marker as nothing removed.
#[test]
fn a_marker_that_cannot_tell_finishes_the_reset() {
    for (text, emptied) in [
        (marker_of_version_1().as_bytes(), reason()),
        (b"version = 2\nmigra".as_slice(), Emptied::MarkerUnread),
    ] {
        let (roots, _fake, dir) = marked(100);
        std::fs::write(dir.join(MARKER), text).unwrap();
        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
        assert_eq!(telemetry.store.emptied(), Some(emptied));
        assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
        assert!(!dir.join(MARKER).exists());
    }
}

/// A marker beside the whole store that cannot be removed, by a failed unlink or a failed sync of
/// the directory, keeps telemetry off for that start with every row, so no store opens beside a
/// marker. The next start keeps the rows. Break: open the store though the marker stays.
#[test]
fn a_marker_beside_the_store_that_does_not_go_keeps_telemetry_off_and_the_rows() {
    for step in ["unlink", "sync"] {
        let (roots, _fake, dir) = marked(100);
        reset::hook::fail_step(&dir, step);
        let telemetry = started(asked(&roots, Storage::Memory));
        reset::hook::clear(&dir);
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed, "{step}");
        assert!(
            matches!(telemetry.store.off(), Some(Off::StoreFile { .. })),
            "{step}: {:?}",
            telemetry.store.off()
        );
        assert_eq!(rows_in(&dir.join(FILE)), 100, "{step}");
        drop(telemetry);

        let telemetry = started(asked(&roots, Storage::Memory));
        assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready, "{step}");
        assert_eq!(telemetry.store.emptied(), None, "{step}");
        assert_eq!(
            telemetry.store.reader().unwrap().count().unwrap(),
            100,
            "{step}"
        );
    }
}

/// The text of a marker reads only in the form of its version: version 2 with each word of the
/// removals, version 1, and nothing else, each prefix of them included. Break: read a marker by its
/// keys alone.
#[test]
fn a_marker_reads_only_in_the_form_of_its_version() {
    let (roots, _fake, dir) = marked(100);
    let placed = mount::settle(&asked(&roots, Storage::Memory)).unwrap();
    let held = placed.file.held().unwrap();
    let begun = std::fs::read(dir.join(MARKER)).unwrap();
    assert!(String::from_utf8_lossy(&begun).contains("removed = false\n"));
    reset::mark_removed(held, reason()).unwrap();
    let removed = std::fs::read(dir.join(MARKER)).unwrap();
    assert!(String::from_utf8_lossy(&removed).contains("removed = true\n"));
    for whole in [
        begun.as_slice(),
        removed.as_slice(),
        marker_of_version_1().as_bytes(),
    ] {
        std::fs::write(dir.join(MARKER), whole).unwrap();
        assert_eq!(reset::found(held).unwrap().unwrap().emptied, reason());
        for cut in 0..whole.len() {
            std::fs::write(dir.join(MARKER), &whole[..cut]).unwrap();
            assert_eq!(
                reset::found(held).unwrap().unwrap().emptied,
                Emptied::MarkerUnread,
                "{cut}"
            );
        }
    }
    std::fs::write(dir.join(MARKER), b"version = 3\nmigration = 10\n").unwrap();
    assert_eq!(
        reset::found(held).unwrap().unwrap().emptied,
        Emptied::MarkerUnread
    );
}

/// QP-X-001: a check of the main file beside the marker that fails, after the first removal, keeps
/// the marker with its reason and every file, and turns the log off with the cause. The next start,
/// whose check works, finishes the reset with the reason of the marker. Break: read a failed check
/// as the main file there, and the start drops the marker as nothing removed.
#[test]
fn a_failed_check_of_the_main_file_keeps_the_marker_and_its_reason() {
    let (roots, _fake, dir) = marked(100);
    std::fs::remove_file(dir.join(FILE)).unwrap();
    std::fs::write(dir.join("telemetry.sqlite-wal"), b"left").unwrap();
    let marker = std::fs::read(dir.join(MARKER)).unwrap();
    reset::hook::fail_step(&dir, "check");
    let telemetry = started(asked(&roots, Storage::Memory));
    reset::hook::clear(&dir);
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Failed);
    assert!(
        matches!(telemetry.store.off(), Some(Off::StoreFile { .. })),
        "{:?}",
        telemetry.store.off()
    );
    assert_eq!(std::fs::read(dir.join(MARKER)).unwrap(), marker);
    assert_eq!(
        std::fs::read(dir.join("telemetry.sqlite-wal")).unwrap(),
        b"left"
    );
    drop(telemetry);

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert_eq!(telemetry.store.emptied(), Some(reason()));
    assert!(!dir.join(MARKER).exists());
}

/// QP-A-001: a real reset through its second marker. At the gate before the empty file, the marker
/// says `removed = true`. A stop that gives up during the first step of the migration of the
/// replacement leaves that marker beside a half-made store, and the next start finishes the reset
/// with the reason of the first: the copy of migration 10, and no row. Break: leave out the second
/// marker, and the next start keeps the half-made store as the store of before.
#[test]
fn a_real_reset_writes_its_second_marker_before_the_replacement() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let dir = directory(&roots);
    old_log(&dir, 60_000);
    // Each gate is held once the writer passed the points of the open of the old store, which
    // reaches the same points before its migration is refused.
    let before = Gate::hold(&dir, Point::BeforeReset).unwrap();
    let mut first = TelemetryStore::start_unplaced(retention());
    first.writer.place(asked(&roots, Storage::Memory));
    assert!(before.reached(OUTER));
    let text = std::fs::read_to_string(dir.join(MARKER)).unwrap();
    assert!(text.contains("removed = false\n"), "{text}");
    let removed = Gate::hold(&dir, Point::AfterRemovals).unwrap();
    drop(before);
    assert!(removed.reached(OUTER));
    let text = std::fs::read_to_string(dir.join(MARKER)).unwrap();
    assert!(text.contains("removed = true\n"), "{text}");
    assert!(!dir.join(FILE).exists(), "the removals are done");
    let in_step = Gate::hold(&dir, Point::InStep).unwrap();
    drop(removed);
    assert!(in_step.reached(OUTER));
    let stage = Arc::clone(&first.store.stage);
    drop(first);
    drop(in_step);
    let began = Instant::now();
    while stage.now() == Lifecycle::Opening {
        assert!(began.elapsed() < OUTER, "the stop never ended the open");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        dir.join(MARKER).exists(),
        "the marker stays beside the half-made store"
    );

    let telemetry = started(asked(&roots, Storage::Memory));
    assert_eq!(telemetry.store.lifecycle(), Lifecycle::Ready);
    assert!(
        matches!(
            telemetry.store.emptied(),
            Some(Emptied::Room { migration: 10, .. })
        ),
        "{:?}",
        telemetry.store.emptied()
    );
    assert_eq!(telemetry.store.reader().unwrap().count().unwrap(), 0);
    assert!(!dir.join(MARKER).exists());
}
