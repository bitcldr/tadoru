//! The room of a redaction, checked before its first write (`room/redaction.rs`). The
//! tests give the free space through `gate::Room`, as the tests of the migrations do, and watch the
//! steps of the redaction through `redaction_steps`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use rusqlite::params;

use super::gate::{Reported, Room, TempApart};
use super::live_tests::{HOUR, Log, NOW, log};
use super::redact_figure_tests::{filled, questions};
use super::room::redaction::tests::{BUDGET, exact_figure, quick_figure};
use super::room::redaction::{Figure, Found, TempDisk, disk_of, needed};
use super::*;
use crate::QueryFacts;
use crate::testing as t;
use crate::writer::off_unguarded;
use crate::writer::redaction::redact_column;
use crate::writer::redaction::redaction_steps::{self, Step};

/// The state root of `log`.
pub(super) fn root(log: &Log) -> std::path::PathBuf {
    log.path.parent().unwrap().to_path_buf()
}

/// A redaction of `column` on the writer connection of `log`, as the writer runs it.
pub(super) fn redact(log: &mut Log, column: Column, purge: bool) -> Result<usize, StoreError> {
    redact_column(
        &mut log.writer,
        &log.path,
        column,
        purge,
        "test",
        NOW,
        &log.privacy,
    )
}

/// [`redact`] under a [`scrub::Redacting`] of the writer connection of `log`, as the writer begins
/// one: `secure_delete = ON` and `synchronous = FULL`, set back after it.
pub(super) fn redact_redacting(
    log: &mut Log,
    column: Column,
    purge: bool,
) -> Result<usize, StoreError> {
    let mut redacting = scrub::Redacting::begin(&mut log.writer)?;
    redact_column(
        redacting.connection(),
        &log.path,
        column,
        purge,
        "test",
        NOW,
        &log.privacy,
    )
}

/// How many rows carry a value of `column`.
pub(super) fn carrying(log: &Log, column: Column) -> i64 {
    log.writer
        .query_row(
            &format!("SELECT COUNT(*) FROM queries WHERE {}", column.carried()),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// How many redactions are written down.
pub(super) fn redactions(log: &Log) -> i64 {
    log.writer
        .query_row("SELECT COUNT(*) FROM redactions", [], |row| row.get(0))
        .unwrap()
}

/// Whether the `UPDATE` of the next redaction on this thread starts.
fn watch_the_update() -> Rc<Cell<bool>> {
    let started = Rc::new(Cell::new(false));
    let seen = Rc::clone(&started);
    redaction_steps::set(move |step| {
        if step == Step::Update {
            seen.set(true);
        }
    });
    started
}

/// Where the disk does not hold the redaction, it refuses before its `UPDATE` starts, with both
/// figures: every value stays, no redaction is written down, and the refusal names the exact
/// figure, since the quick one did not fit. Break: check the room after the `UPDATE`, and the
/// update starts before the refusal.
#[test]
fn a_redaction_without_room_refuses_before_its_update() {
    let mut log = filled(300);
    let carried = carrying(&log, Column::Name);
    let _room = Room::report(&root(&log), Reported::Free(1)).unwrap();
    let started = watch_the_update();
    let refused = redact(&mut log, Column::Name, true);
    redaction_steps::clear();
    let exact = exact_figure(&log.writer, Column::Name, true);
    assert_eq!(exact.1, Found::Exact);
    match refused {
        Err(StoreError::NoRoomToRedact {
            column,
            needed: asked,
            free,
            ..
        }) => {
            assert_eq!((column, free), ("name", 1));
            assert_eq!(asked, needed(&exact.0, true));
        }
        other => panic!("{other:?}"),
    }
    assert!(!started.get(), "the update started before the refusal");
    assert_eq!(carrying(&log, Column::Name), carried);
    assert_eq!(redactions(&log), 0);
}

/// The figure decides to the byte: one byte short refuses, the figure itself clears. The exact
/// figure is smaller than the quick one, so a disk that holds the exact figure alone clears.
/// Break: compare the quick figure alone, and the redaction with the exact room refuses.
#[test]
fn the_exact_figure_decides_to_the_byte() {
    let mut log = filled(300);
    let (exact, _) = exact_figure(&log.writer, Column::Name, false);
    let exact = needed(&exact, true);
    let quick = needed(&quick_figure(&log.writer, Column::Name, false), true);
    assert!(exact < quick, "{exact} {quick}");
    {
        let _room = Room::report(&root(&log), Reported::Free(exact - 1)).unwrap();
        assert!(matches!(
            redact(&mut log, Column::Name, false),
            Err(StoreError::NoRoomToRedact { .. })
        ));
    }
    let _room = Room::report(&root(&log), Reported::Free(exact)).unwrap();
    assert_eq!(redact(&mut log, Column::Name, false).unwrap(), 300);
    assert_eq!(carrying(&log, Column::Name), 0);
    assert_eq!(redactions(&log), 1);
}

/// A measure that runs past its time refuses with the quick figure, though the exact one would
/// fit. Break: let the measure run on past its time, and the redaction clears.
#[test]
fn a_measure_past_its_time_refuses_with_the_quick_figure() {
    let mut log = filled(300);
    let (exact, _) = exact_figure(&log.writer, Column::Name, false);
    let quick = quick_figure(&log.writer, Column::Name, false);
    let _room = Room::report(&root(&log), Reported::Free(needed(&exact, true))).unwrap();
    BUDGET.with(|budget| budget.set(Some(Duration::ZERO)));
    let refused = redact(&mut log, Column::Name, false);
    BUDGET.with(|budget| budget.set(None));
    match refused {
        Err(StoreError::NoRoomToRedact { needed: asked, .. }) => {
            assert_eq!(asked, needed(&quick, true));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(redactions(&log), 0);
}

/// The time of the exact measure stops a statement that runs past it, not only the steps between
/// two statements: where no row carries a name any more, the measure reads every row in one
/// statement, and checks its time nowhere else. Control: in its time, the same measure finds
/// nothing to clear. Break: measure with no progress handler on the connection, and the statement
/// runs to its end, past its time.
#[test]
fn the_time_of_the_measure_stops_a_statement_that_runs_past_it() {
    let mut log = filled(2_000);
    {
        let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
        redact(&mut log, Column::Name, false).unwrap();
    }
    // A disk with no room at all, so the quick figure does not fit and the exact measure runs.
    let _room = Room::report(&root(&log), Reported::Free(0)).unwrap();
    let measured =
        room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false).unwrap();
    assert_eq!(measured.measured.found, Found::NothingToClear, "control");
    BUDGET.with(|budget| budget.set(Some(Duration::ZERO)));
    let measured = room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false);
    BUDGET.with(|budget| budget.set(None));
    assert_eq!(measured.unwrap().measured.found, Found::OutOfTime);
}

const MIB: u64 = 1024 * 1024;

/// A statement of about a million steps of SQLite, past the steps between two calls of a handler.
const LONG: &str =
    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000000)
     SELECT count(*) FROM n";

/// A log where no row carries a name any more, on a disk with no room, so a redaction of `name`
/// runs the exact measure.
fn measured_exactly() -> Log {
    let mut log = filled(2_000);
    {
        let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
        redact(&mut log, Column::Name, false).unwrap();
    }
    log
}

/// A put of a handler that fails takes its callback off at once, as SQLite has freed the closure
/// that it reads: after a deadline of the measure that does not go on, past its time, and after a
/// guard that does not go on, whose measure of the size does not read, a long statement runs to
/// its end. Break: leave the callback on after a put that fails, and the handler stops it.
#[test]
fn a_handler_whose_put_fails_is_taken_off() {
    let mut log = measured_exactly();
    let _room = Room::report(&root(&log), Reported::Free(0)).unwrap();
    BUDGET.with(|budget| budget.set(Some(Duration::ZERO)));
    guard::failed_put::arm();
    let measured = room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false);
    BUDGET.with(|budget| budget.set(None));
    assert!(measured.is_err(), "the put of the deadline failed");
    let counted: i64 = log.writer.query_row(LONG, [], |row| row.get(0)).unwrap();
    assert_eq!(counted, 1_000_000);

    guard::resident_for_tests::give([Some(400 * MIB), None, None]);
    let watch = guard::Guard::of(crate::Room::new(16).unwrap()).watch();
    guard::failed_put::arm();
    assert!(watch.install(&mut log.writer).is_err());
    let counted: i64 = log.writer.query_row(LONG, [], |row| row.get(0)).unwrap();
    assert_eq!(counted, 1_000_000);
}

/// The guard of the writer of a store in memory is back on its connection after the exact measure,
/// in place of the deadline: a long statement whose growth passes the limit of the guard, a quarter
/// of 16 MiB, is stopped. Control: before the measure, with no guard on the connection, the same
/// statement runs to its end. Break: leave the deadline on after the measure, and the statement
/// runs to its end.
#[test]
fn the_guard_is_back_on_the_writer_after_the_measure() {
    let mut log = measured_exactly();
    let _room = Room::report(&root(&log), Reported::Free(0)).unwrap();
    let base = 400 * MIB;
    guard::resident_for_tests::give([Some(base)]);
    guard::writer::set(guard::Guard::of(crate::Room::new(16).unwrap()).watch());
    let counted: i64 = log.writer.query_row(LONG, [], |row| row.get(0)).unwrap();
    assert_eq!(counted, 1_000_000, "control");
    let measured = room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false);
    assert_eq!(measured.unwrap().measured.found, Found::NothingToClear);
    guard::resident_for_tests::give([Some(base + 4 * MIB + 1)]);
    let stopped = log.writer.query_row(LONG, [], |row| row.get::<_, i64>(0));
    guard::writer::let_go();
    let error = stopped.expect_err("the guard stopped the statement");
    assert!(error.to_string().contains("interrupt"), "{error}");
}

/// The writer of `log` as the writer of a store in memory runs it: its guard on its connection and
/// in the slot of its thread, from the size `base`, with a limit of a quarter of 16 MiB.
fn guarded(log: &mut Log, base: u64) {
    guard::resident_for_tests::give([Some(base)]);
    let watch = guard::Guard::of(crate::Room::new(16).unwrap()).watch();
    watch.install(&mut log.writer).unwrap();
    guard::writer::set(watch);
}

/// A deadline of the measure that does not go on took the guard off with it, and the measure puts
/// the guard back before it answers its error: the writer stays on, and a long statement whose
/// growth passes the limit of the guard is stopped. Break: answer the error with no guard put back,
/// and the statement runs to its end.
#[test]
fn a_deadline_that_does_not_go_on_puts_the_guard_back() {
    let mut log = measured_exactly();
    let _room = Room::report(&root(&log), Reported::Free(0)).unwrap();
    let base = 400 * MIB;
    guarded(&mut log, base);
    guard::failed_put::arm();
    let measured = room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false);
    assert!(measured.is_err(), "the put of the deadline failed");
    assert_eq!(guard::writer::take_lost(), None, "the guard went back");
    guard::resident_for_tests::give([Some(base + 4 * MIB + 1)]);
    let stopped = log.writer.query_row(LONG, [], |row| row.get::<_, i64>(0));
    guard::writer::let_go();
    let error = stopped.expect_err("the guard stopped the statement");
    assert!(error.to_string().contains("interrupt"), "{error}");
}

/// A guard that does not go back after the measure turns the log off before the writer runs
/// another statement: the measure answers its error, the writer keeps why, and the stage is off,
/// with that reason, until a restart. Breaks: keep no reason where the put back fails, and the log
/// stays on; let the writer go on, and the stage stays ready.
#[test]
fn a_guard_that_does_not_go_back_turns_the_log_off() {
    let mut log = measured_exactly();
    let _room = Room::report(&root(&log), Reported::Free(0)).unwrap();
    guarded(&mut log, 400 * MIB);
    // The deadline does not go on, and nor does the guard after it.
    guard::failed_put::arm();
    guard::failed_put::arm();
    let measured = room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false);
    assert!(measured.is_err(), "the measure answered");
    let stage = Stage::new(Lifecycle::Ready);
    assert!(off_unguarded(&stage, &log.path), "the writer went on");
    assert!(
        !off_unguarded(&stage, &log.path),
        "the reason is taken once"
    );
    guard::writer::let_go();
    assert_eq!(stage.now(), Lifecycle::Failed);
    match stage.off.get() {
        Some(Off::StoreFile { problem, .. }) => assert!(problem.contains("guard"), "{problem}"),
        other => panic!("{other:?}"),
    }
}

/// The free space is read again just before the decision: room that went while the redaction
/// measured is room that it does not count. Break: decide on the free space read before the
/// measure, and the redaction clears.
#[test]
fn the_free_space_is_read_again_before_the_decision() {
    let mut log = filled(300);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    let lower: Rc<RefCell<Option<Room>>> = Rc::new(RefCell::new(None));
    let held = Rc::clone(&lower);
    redaction_steps::set(move |step| {
        if step == Step::Decision {
            *held.borrow_mut() = Some(Room::report(&state_root, Reported::Free(1)).unwrap());
        }
    });
    let refused = redact(&mut log, Column::Name, false);
    redaction_steps::clear();
    assert!(
        matches!(refused, Err(StoreError::NoRoomToRedact { free: 1, .. })),
        "{refused:?}"
    );
    assert_eq!(redactions(&log), 0);
}

/// A column that no row carries any more needs no room for the table: the `UPDATE` writes
/// nothing, and the redaction clears with the room of the scrub and the margin. Break: count the
/// trees of a cleared column, and the second redaction refuses.
#[test]
fn a_cleared_column_needs_no_room_for_the_table() {
    let mut log = filled(300);
    {
        let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
        redact(&mut log, Column::Name, false).unwrap();
    }
    let (figure, found) = exact_figure(&log.writer, Column::Name, false);
    assert_eq!(found, Found::NothingToClear);
    assert_eq!(
        (figure.wal, figure.growth, figure.temp),
        (0, 0, 0),
        "{figure:?}"
    );
    let _room = Room::report(&root(&log), Reported::Free(needed(&figure, true))).unwrap();
    assert_eq!(redact(&mut log, Column::Name, false).unwrap(), 0);
    assert_eq!(redactions(&log), 2);
}

/// Few rows beside large lists: a disk that holds the exact figure of the rows, far less than the
/// file, clears them. Break: decide on the quick figure alone, and the redaction refuses.
#[test]
fn a_redaction_of_few_rows_beside_large_lists_clears() {
    let mut log = log();
    for hour in 1..=40 {
        log.write(&questions(HOUR - hour * HOUR_MS, 120));
    }
    log.fold();
    log.writer
        .execute(
            "DELETE FROM queries WHERE at < ?1",
            params![HOUR - 2 * HOUR_MS],
        )
        .unwrap();
    let (kept, _) = exact_figure(&log.writer, Column::Name, false);
    let _room = Room::report(&root(&log), Reported::Free(needed(&kept, true))).unwrap();
    assert_eq!(redact(&mut log, Column::Name, false).unwrap(), 240);
}

/// A redaction of `client` with too little room for the fold of its waiting rows folds nothing,
/// clears nothing and writes nothing down: the fold is inside the checked transaction. Break: fold
/// and commit before the check, and the watermark moves.
#[test]
fn a_refused_redaction_of_clients_folds_nothing() {
    let mut log = filled(100);
    log.write(&questions(HOUR, 50));
    let watermark = log.watermark();
    let _room = Room::report(&root(&log), Reported::Free(1)).unwrap();
    assert!(matches!(
        redact(&mut log, Column::Client, false),
        Err(StoreError::NoRoomToRedact { .. })
    ));
    assert_eq!(log.watermark(), watermark, "a refused redaction folded");
    assert_eq!(redactions(&log), 0);
}

/// Before the first reload of the switches, a redaction of `client` that does not pass through the
/// writer still refuses at once at its fold, rather than fold nothing, and the transaction keeps
/// every row and writes no record. Control: with the switches known, the same call clears. Break:
/// let `fold_pending` return at once where the switches are not known, as it did, and the first
/// call clears the rows.
#[test]
fn a_redaction_of_clients_before_the_switches_refuses() {
    let mut log = filled(100);
    log.write(&questions(HOUR, 50));
    let watermark = log.watermark();
    let unknown = Switches::default();
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    let began = Instant::now();
    let refused = redact_column(
        &mut log.writer,
        &log.path,
        Column::Client,
        false,
        "test",
        NOW,
        &unknown,
    );
    assert!(
        matches!(refused, Err(StoreError::PrivacyNotRead)),
        "{refused:?}"
    );
    assert!(began.elapsed() < Duration::from_secs(10));
    assert_eq!(carrying(&log, Column::Client), 150);
    assert_eq!(log.watermark(), watermark, "a refused redaction folded");
    assert_eq!(redactions(&log), 0);
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 150);
    assert_eq!(redactions(&log), 1);
}

/// SQLite's temporary directory on another file system with too little room: the redaction refuses
/// and names the directory; with room, it clears. Break: count the temporary files on the disk of
/// the log alone, and the first redaction clears.
#[test]
fn a_temporary_directory_apart_is_checked_on_its_own() {
    let mut log = filled(300);
    let elsewhere = tempfile::tempdir().unwrap();
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    {
        let _apart = TempApart::report(&state_root, elsewhere.path(), Some(0));
        match redact(&mut log, Column::Client, false) {
            Err(StoreError::NoTempRoomToRedact {
                directory, free, ..
            }) => {
                assert_eq!((directory.as_path(), free), (elsewhere.path(), 0));
            }
            other => panic!("{other:?}"),
        }
    }
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(u64::MAX));
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 300);
}

/// A redaction of `client` where no row carries a client still folds the waiting rows, whose names
/// the sorts of the fold write to temporary files: a temporary disk with no room refuses it. Break:
/// count no temporary files where the `UPDATE` clears nothing, and the redaction clears.
#[test]
fn the_sorts_of_the_fold_count_where_nothing_is_cleared() {
    let mut log = filled(100);
    log.privacy.set(crate::Privacy {
        store_names: true,
        store_clients: false,
    });
    log.writer
        .execute(
            "UPDATE queries SET client = NULL, client_name = NULL, via = NULL, block_group = NULL,
                    client_group = NULL, transport = NULL",
            [],
        )
        .unwrap();
    log.write(&questions(HOUR, 50));
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(0));
    match redact(&mut log, Column::Client, false) {
        Err(StoreError::NoTempRoomToRedact { needed, free, .. }) => {
            assert!(needed > 0);
            assert_eq!(free, 0);
        }
        other => panic!("{other:?}"),
    }
}

/// A temporary directory whose disk cannot be read is not the disk of the log: its files go
/// unchecked, with a warning, and do not count against the log. Break: count them on the disk of
/// the log, and a redaction with the room of the log alone refuses.
#[test]
fn an_unread_temporary_disk_is_not_the_disk_of_the_log() {
    let mut log = filled(300);
    let state_root = root(&log);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    assert!(exact.temp > 0);
    let elsewhere = tempfile::tempdir().unwrap();
    let _apart = TempApart::report(&state_root, elsewhere.path(), None);
    let _room = Room::report(&state_root, Reported::Free(needed(&exact, false))).unwrap();
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 300);
}

/// A second reading of the free space that fails, after a first that is short, decides on the
/// first: the redaction refuses. Break: run unchecked where the second reading fails, and it clears.
#[test]
fn a_failed_second_reading_decides_on_the_first() {
    let mut log = filled(300);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(1)).unwrap();
    let failed: Rc<RefCell<Option<Room>>> = Rc::new(RefCell::new(None));
    let held = Rc::clone(&failed);
    redaction_steps::set(move |step| {
        if step == Step::Decision {
            *held.borrow_mut() = Some(Room::report(&state_root, Reported::Failed).unwrap());
        }
    });
    let refused = redact(&mut log, Column::Name, false);
    redaction_steps::clear();
    assert!(
        matches!(refused, Err(StoreError::NoRoomToRedact { free: 1, .. })),
        "{refused:?}"
    );
}

/// Where only the temporary disk is short and no fold is part of its files, the exact measure does
/// not run: it cannot narrow the files of the `UPDATE`. Break: run the exact measure whenever a
/// disk is short, and the figure is the exact one.
#[test]
fn a_short_temporary_disk_alone_skips_the_exact_measure() {
    let mut log = filled(300);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(0));
    log.writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let measured =
        room::redaction::room_of(&mut log.writer, &log.path, Column::Name, false).unwrap();
    log.writer.execute_batch("ROLLBACK").unwrap();
    assert_eq!(measured.measured.found, Found::Quick);
    assert!(matches!(
        measured.refusal(&log.path, Column::Name),
        Some(StoreError::NoTempRoomToRedact { .. })
    ));
}

/// The steps of a redaction come in order: the decision, then the fold of `client`, then the
/// `UPDATE`; a refusal stops at the decision, before any fold. Break: fold before the check of the
/// room, inside the transaction, and the fold comes first.
#[test]
fn the_fold_comes_after_the_decision() {
    let order = |free: u64| -> Vec<Step> {
        let mut log = filled(100);
        log.write(&questions(HOUR, 20));
        let _room = Room::report(&root(&log), Reported::Free(free)).unwrap();
        let seen: Rc<RefCell<Vec<Step>>> = Rc::new(RefCell::new(Vec::new()));
        let record = Rc::clone(&seen);
        redaction_steps::set(move |step| record.borrow_mut().push(step));
        let _ = redact(&mut log, Column::Client, false);
        redaction_steps::clear();
        seen.borrow().clone()
    };
    assert_eq!(order(u64::MAX), [Step::Decision, Step::Fold, Step::Update]);
    assert_eq!(order(1), [Step::Decision]);
}

/// The directory that SQLite takes for its temporary files exists and can be written.
#[test]
fn the_temporary_directory_is_one_that_sqlite_can_write() {
    let directory = room::redaction::temp_directory().unwrap();
    assert!(directory.is_dir(), "{}", directory.display());
}

/// A directory in the state root is on the disk of the query log.
#[test]
fn a_directory_beside_the_log_is_on_its_disk() {
    let log = log();
    let beside = log.path.parent().unwrap().join("temp");
    std::fs::create_dir(&beside).unwrap();
    assert_eq!(disk_of(&log.path, beside), TempDisk::Same);
}

/// The fold frees the lists that its hours hold now, whatever their size: long lists that a
/// redaction of names without a purge kept, beside rows whose names are gone, are freed and zeroed,
/// and the frames of the redaction stay under the figure. Break: bound the freed lists by the keys
/// of the rows, and the frames pass it.
#[test]
fn the_fold_frees_the_lists_that_its_hours_hold() {
    let mut log = log();
    for back in 0..3 {
        log.write(&long_named(HOUR - back * HOUR_MS, 1000, 1000));
    }
    log.fold();
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    redact(&mut log, Column::Name, false).unwrap();
    // Rows with no name wait in the same hours, so the lists of the fold are of `other` alone.
    for back in 0..3 {
        let rows: Vec<QueryRow> = (0..50)
            .map(|row| {
                t::row(QueryFacts {
                    name: None,
                    ..super::live_tests::asked(
                        HOUR - back * HOUR_MS + 5000 + row,
                        3,
                        1,
                        0,
                        Source::Forwarded,
                    )
                })
            })
            .collect();
        log.write(&rows);
    }
    room::checkpoint_now(&log.writer, &log.path);
    let (figure, _) = exact_figure(&log.writer, Column::Client, false);
    let wal_before = sizes(&log.path).1;
    redact_redacting(&mut log, Column::Client, false).unwrap();
    let frames = sizes(&log.path).1.saturating_sub(wal_before);
    assert!(frames <= figure.frames(), "{frames} {figure:?}");
}

/// A backlog of updates alone, with `store_clients` off: the redaction of `client` clears nothing,
/// but the fold still sorts every waiting row to find their hours, so a temporary disk with no room
/// refuses it. Break: count the sorts of the fold from the questions alone, and it clears.
#[test]
fn a_backlog_of_updates_counts_its_sort() {
    let mut log = filled(50);
    log.privacy.set(crate::Privacy {
        store_names: true,
        store_clients: false,
    });
    log.writer
        .execute(
            "UPDATE queries SET client = NULL, client_name = NULL, via = NULL, block_group = NULL,
                    client_group = NULL, transport = NULL",
            [],
        )
        .unwrap();
    let updates: Vec<QueryRow> = (0..40)
        .map(|row| {
            t::row(QueryFacts {
                kind: Kind::Update,
                ..super::live_tests::asked(HOUR + row, 2, 6, 0, Source::Local)
            })
        })
        .collect();
    log.write(&updates);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Free(u64::MAX)).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(0));
    assert!(
        matches!(
            redact(&mut log, Column::Client, false),
            Err(StoreError::NoTempRoomToRedact { free: 0, .. })
        ),
        "a backlog of updates passed a full temporary disk"
    );
}

/// No statement of the measure sorts into a temporary tree, so the measure writes no temporary file
/// of its own on a disk that may be full. Break: find the waiting hours with `DISTINCT`, and its
/// plan uses a temporary tree.
#[test]
fn the_measure_writes_no_temporary_tree() {
    let log = filled(10);
    let lists: Vec<String> = [("stats_domains", "name"), ("stats_clients", "client")]
        .iter()
        .map(|(table, column)| {
            format!(
                "SELECT COUNT(*), COALESCE(MAX(length(CAST({column} AS BLOB))), 0)
                   FROM {table} WHERE hour = ?1"
            )
        })
        .collect();
    let mut statements = vec![
        room::redaction::SHAPE.to_owned(),
        room::redaction::HOUR_ROWS.to_owned(),
        room::redaction::WAITING_AT.to_owned(),
        room::redaction::HOUR_KEYS.to_owned(),
        format!(
            "SELECT EXISTS (SELECT 1 FROM queries WHERE {})",
            Column::Client.carried()
        ),
    ];
    statements.extend(lists);
    for statement in statements {
        let mut explained = log
            .writer
            .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
            .unwrap();
        let nulls = vec![rusqlite::types::Null; explained.parameter_count()];
        let plan: Vec<String> = explained
            .query_map(rusqlite::params_from_iter(nulls), |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            plan.iter().all(|step| !step.contains("TEMP B-TREE")),
            "{statement}: {plan:?}"
        );
    }
}

/// A first reading of the free space that fails does not stop the second: a second reading that is
/// short refuses. Break: read again only where the first succeeded, and the redaction runs
/// unchecked.
#[test]
fn a_failed_first_reading_is_read_again() {
    let mut log = filled(300);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Failed).unwrap();
    let short: Rc<RefCell<Option<Room>>> = Rc::new(RefCell::new(None));
    let held = Rc::clone(&short);
    redaction_steps::set(move |step| {
        if step == Step::Decision {
            *held.borrow_mut() = Some(Room::report(&state_root, Reported::Free(1)).unwrap());
        }
    });
    let refused = redact(&mut log, Column::Name, false);
    redaction_steps::clear();
    assert!(
        matches!(refused, Err(StoreError::NoRoomToRedact { free: 1, .. })),
        "{refused:?}"
    );
}

/// Each disk is judged on its own: where the free space of the log cannot be read, a temporary disk
/// whose room is known and short still refuses. Break: skip every check where the log's disk is
/// unread, and the redaction clears.
#[test]
fn an_unread_log_disk_still_checks_the_temporary_disk() {
    let mut log = filled(300);
    let state_root = root(&log);
    let _room = Room::report(&state_root, Reported::Failed).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let _apart = TempApart::report(&state_root, elsewhere.path(), Some(0));
    assert!(matches!(
        redact(&mut log, Column::Client, false),
        Err(StoreError::NoTempRoomToRedact { free: 0, .. })
    ));
}

/// Where the free space cannot be read, the redaction runs without its check.
#[test]
fn an_unread_free_space_lets_the_redaction_run() {
    let mut log = filled(100);
    let _room = Room::report(&root(&log), Reported::Failed).unwrap();
    assert_eq!(redact(&mut log, Column::Name, true).unwrap(), 100);
}

/// The sizes of the file and its `-wal`.
pub(super) fn sizes(path: &Path) -> (u64, u64) {
    let size = |path: &Path| std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    (size(path), size(Path::new(&wal)))
}

/// The bytes of the deleted files that this process holds open: SQLite's temporary files, which it
/// deletes as it opens them. In a child process, so no other test holds a file.
fn held_deleted() -> u64 {
    let mut sum = 0;
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            let deleted = std::fs::read_link(entry.path())
                .is_ok_and(|target| target.to_string_lossy().ends_with("(deleted)"));
            if deleted && let Ok(metadata) = std::fs::metadata(entry.path()) {
                sum += metadata.len();
            }
        }
    }
    sum
}

/// What a redaction and its scrub took, each against its own term of the figure.
#[derive(Debug, Clone, Copy, Default)]
struct Peak {
    /// The write-ahead log at the commit, before the first cut: the frames of the redaction.
    frames: u64,
    /// The file after the first cut, past the file before the redaction: the growth.
    growth: u64,
    /// The write-ahead log after each chunk of the scrub, before the cut that ends it.
    chunk: u64,
    /// The temporary files of its statements.
    temp: u64,
}

/// One way to redact for the measure of the peak.
#[derive(Debug, Clone, Copy)]
enum Way {
    /// Names with a purge, beside 3 x 1024 free pages, so the scrub moves whole chunks.
    Scrub,
    /// Clients, with three waiting hours of the longest names that no fold reached, so the fold
    /// writes new lists, grows the file and sorts long names past a small cache.
    Fold,
    /// Names, while a reader holds the write-ahead log, so the log does not start again.
    Reader,
}

/// The names of `many` questions in `hour`, each its own. A `length` past what a name can hold
/// takes the longest name, of 1004 octets of text.
pub(super) fn long_named(hour: i64, many: usize, length: usize) -> Vec<QueryRow> {
    (0..many)
        .map(|row| {
            t::row(QueryFacts {
                name: Some(match length {
                    0..=200 => t::name(&format!("{row:06}{}.", "n".repeat(length - 7))),
                    _ => t::longest_name(u32::try_from(row).unwrap()),
                }),
                ..super::live_tests::asked(
                    hour + i64::try_from(row).unwrap(),
                    u8::try_from(row % 200).unwrap(),
                    1,
                    0,
                    if row % 3 == 0 {
                        Source::Blocked
                    } else {
                        Source::Forwarded
                    },
                )
            })
        })
        .collect()
}

/// A log of `page_size` pages for `way`, redacted, then scrubbed to the end in chunks of the
/// production size, with the peak of each part and the figure that the redaction measured.
fn peak_of(page_size: u64, way: Way) -> (Peak, Figure) {
    let dir = tempfile::tempdir().unwrap();
    let made = Connection::open(dir.path().join(FILE)).unwrap();
    made.execute_batch(&format!(
        "PRAGMA page_size = {page_size}; PRAGMA auto_vacuum = INCREMENTAL;
         CREATE TABLE made (a); DROP TABLE made;"
    ))
    .unwrap();
    drop(made);
    let mut log = super::live_tests::log_in(dir, Live::default());
    log.write(&questions(HOUR - 3 * HOUR_MS, 1500));
    log.fold();
    let (column, purge) = match way {
        Way::Scrub => {
            // Pages freed by a table that goes: the scrub gives back three chunks of them.
            log.writer
                .execute_batch(&format!(
                    "CREATE TABLE filler (b BLOB);
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3200)
                     INSERT INTO filler SELECT zeroblob({}) FROM n;
                     DROP TABLE filler;",
                    page_size - 100
                ))
                .unwrap();
            (Column::Name, true)
        }
        Way::Fold => {
            for back in 0..3 {
                log.write(&long_named(HOUR - back * HOUR_MS, 1100, 1000));
            }
            (Column::Client, false)
        }
        Way::Reader => (Column::Name, false),
    };
    room::checkpoint_now(&log.writer, &log.path);
    // A small cache, so the sorts and the sets of rows spill to temporary files.
    log.writer.execute_batch("PRAGMA cache_size = 16").unwrap();
    let reader = Connection::open(&log.path).unwrap();
    if matches!(way, Way::Reader) {
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
            .unwrap();
    }
    let (file_before, wal_before) = sizes(&log.path);
    let (figure, _) = exact_figure(&log.writer, column, purge);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watching = Arc::clone(&stop);
    let sampler = std::thread::spawn(move || {
        let mut most = 0;
        while !watching.load(Ordering::SeqCst) {
            most = held_deleted().max(most);
            std::thread::sleep(Duration::from_millis(1));
        }
        most
    });
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    redact_redacting(&mut log, column, purge).unwrap();
    let mut peak = Peak {
        frames: sizes(&log.path).1.saturating_sub(wal_before),
        ..Peak::default()
    };
    drop(reader);
    let watched = Rc::new(RefCell::new((None::<u64>, 0u64)));
    let seen = Rc::clone(&watched);
    let path = log.path.clone();
    scrub::points::set(move |point| {
        let (file, wal) = sizes(&path);
        let mut seen = seen.borrow_mut();
        match point {
            scrub::points::Point::Cut => {
                seen.0.get_or_insert(file);
            }
            scrub::points::Point::Chunk => seen.1 = seen.1.max(wal),
        }
    });
    let mut scrub = scrub::Scrub::owed_in_chunks_of(scrub::SCRUB_PAGES);
    for _ in 0..10_000 {
        if matches!(scrub.step(&log.writer, &log.path), scrub::Stepped::Ended(_)) {
            break;
        }
    }
    scrub::points::clear();
    stop.store(true, Ordering::SeqCst);
    peak.temp = sampler.join().unwrap();
    let (first_cut, chunk) = *watched.borrow();
    peak.growth = first_cut.unwrap_or(file_before).saturating_sub(file_before);
    peak.chunk = chunk;
    (peak, figure)
}

/// In a child process: the peaks of a redaction and its scrub stay under the figure, each part
/// under its own term, for each way, at the page size that the parent gives.
#[test]
#[ignore = "a child of the_peak_of_a_redaction_stays_under_its_figure"]
fn child_measures_the_peak_of_a_redaction() {
    let Some(page_size) = std::env::var_os("TADORU_PEAK_PAGE_SIZE") else {
        return;
    };
    let page_size: u64 = page_size.to_str().unwrap().parse().unwrap();
    for way in [Way::Scrub, Way::Fold, Way::Reader] {
        let (peak, figure) = peak_of(page_size, way);
        let label = format!("{page_size} {way:?}: {peak:?} {figure:?}");
        println!("{label}");
        assert!(peak.frames <= figure.frames(), "frames: {label}");
        assert!(peak.growth <= figure.growth, "growth: {label}");
        assert!(peak.chunk <= figure.scrub, "scrub: {label}");
        assert!(peak.temp <= figure.temp, "temp: {label}");
        match way {
            // Each way reaches the part that it is for, so a term of 0 fails its check.
            Way::Scrub => assert!(peak.chunk > 0, "no chunk moved: {label}"),
            Way::Fold => {
                assert!(peak.growth > 0, "the file did not grow: {label}");
                assert!(peak.temp > 0, "no temporary file: {label}");
            }
            Way::Reader => assert!(peak.frames > 0, "{label}"),
        }
    }
}

/// The peak of the file, the write-ahead log and the temporary files of a redaction of each column,
/// with and without a purge, through its scrub in chunks of the production size, stays under its
/// figure, at pages of 4, 8 and 16 KiB, each part under its own term: the frames at the commit, the
/// growth of the file at the first cut, the log of a chunk of the scrub, and the temporary files.
/// Breaks: a term of 0 for the scrub, the growth or the temporary files, or the index left out of
/// the frames, and a peak passes its term.
#[test]
fn the_peak_of_a_redaction_stays_under_its_figure() {
    for page_size in [4096, 8192, 16384] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "redact_room_tests::child_measures_the_peak_of_a_redaction",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("TADORU_PEAK_PAGE_SIZE", page_size.to_string())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "the peak at {page_size} passed its figure"
        );
    }
}
