//! The judgment of the start and the sweep of the drain: which
//! points the start keeps, which zones a change sends unrepaired, and what a panic stops.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::super::tests::{ZONE_RECORDS, command as generation_of, replace, roots_of};
use super::*;
use crate::command::journal::book::times::testing::ModeSeen;
use crate::command::journal::updates::tests::{
    add, command, generation, journal, note, restarted, serving,
};
use settings::live::Live;

pub(super) fn example() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// A manager that serves `example.test` with the store of the times open and judged, as the
/// server start leaves it.
pub(super) fn ready() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    manager.zones().start_record_times_as_a_start();
    (dir, manager, live)
}

/// The times that this process knows of `example-test`: `None` where the zone is unrepaired or
/// not judged.
pub(super) fn known(manager: &ConfigManager) -> Option<Arc<KnownTimes>> {
    manager.locked_for_tests(|locked| locked.times_known(&example()).flatten())
}

/// The rows and the point of `example-test` that the store on the disk holds, read as a start
/// reads them.
pub(super) fn stored(dir: &tempfile::TempDir) -> Option<state::record_times::ZoneTimes> {
    let start = state::state_file::open_at_start(&dir.path().join("state"), &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap();
    start.zones.get("example-test").cloned()
}

/// A part that does not open leaves the times of the process unavailable, which the start sets
/// with the gate of the applier held. Here the marker of a publication stands after the open of the
/// state file, which the open of the part refuses. Break: the start leaves the mode as it found it
/// where the open fails.
#[test]
fn a_store_that_does_not_open_leaves_the_times_unavailable() {
    let (dir, manager, _live) = serving();
    let state_root = dir.path().join("state");
    let mut opened = state::state_file::open_at_start(&state_root, &mut |_| {}).unwrap();
    std::fs::create_dir_all(state_root.join(state::publish::MARKER)).unwrap();
    let times = opened.record_times();
    assert!(
        matches!(times, Err(state::StoreError::PublicationPending { .. })),
        "{times:?}"
    );
    manager.zones().start_record_times(times);
    let mode = manager.locked_for_tests(|locked| locked.zone_book().times_mode_for_tests());
    assert_eq!(
        mode,
        ModeSeen::Unavailable,
        "the mode after an open that failed"
    );
}

/// Give `example-test` the rows `rows` at the point of the view now, in the store and in memory,
/// as a writer of an earlier change would have left them.
fn seed(manager: &ConfigManager, rows: &[TimedRow]) {
    let applying = manager.hold_applying().unwrap();
    let point = applying
        .locked()
        .built_view()
        .unwrap()
        .times_point(&example())
        .unwrap();
    applying.locked().zone_book().times_for_tests(|times| {
        let Mode::Ready(store) = &times.mode else {
            panic!("the store is ready");
        };
        store
            .write("example-test", TimesWrite::Whole { rows }, &point)
            .unwrap();
        let rows = rows.iter().copied().collect();
        times.zones.insert(
            example(),
            Known::Rows(Arc::new(KnownTimes {
                point: Some(point),
                rows: Arc::new(rows),
            })),
        );
    });
}

/// One row of a made-up identity, at `at`.
fn row(at: i64) -> TimedRow {
    (
        [7; 32],
        Timed::new(300, Switch::On, UnixSeconds::new(at)).unwrap(),
    )
}

/// A zone with no point in the store starts known with no rows; a manager that no start opened,
/// as the command line with the server stopped, writes no point and no time. Break: open
/// the store with the live pointer.
#[test]
fn a_zone_with_no_point_starts_with_no_rows_and_no_start_writes_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    assert!(manager.locked_for_tests(|locked| locked.times_known(&example()).is_none()));
    let written: i64 =
        rusqlite::Connection::open(dir.path().join("state").join(state::publish::FILE))
            .unwrap()
            .query_row(
                "SELECT (SELECT count(*) FROM points) + (SELECT count(*) FROM times)",
                [],
                |row| row.get(0),
            )
            .unwrap();
    assert_eq!(
        written, 0,
        "a manager that no start opened writes no point and no time"
    );
    manager.zones().start_record_times_as_a_start();
    let known = known(&manager).expect("known");
    assert!(known.rows.is_empty() && known.point.is_none());
}

/// A restart keeps the rows of a zone whose point is the zone. A point ahead of the head that the
/// start serves, as after a frame that the start cuts, and a point behind it, as after a change
/// that wrote no time, leave the zone unrepaired. Breaks: keep a point of the same revision
/// whatever its head.
#[test]
fn the_start_keeps_a_point_at_the_zone_alone() {
    let (dir, manager, _live) = ready();
    seed(&manager, &[row(150)]);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(known(&manager).unwrap().rows.len(), 1, "kept");
    drop(manager);

    // Behind: a change that a manager with no store makes.
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "behind"
    );

    // Ahead: the point at the last frame, and the frame then cut by the start.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 8)), UnixSeconds::new(210))
        .unwrap();
    manager.zones().start_record_times_as_a_start();
    seed(&manager, &[row(150)]);
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..bytes.len() - 1]).unwrap();
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "ahead"
    );
}

/// A zone that the start stops gives no point: with rows in the store it is unrepaired, and with
/// none it starts with no rows, which no frame of its stopped stand-in fills. Breaks: keep the rows
/// of a zone that gives no point; take the stand-in as the zone before a frame.
#[test]
fn a_zone_that_the_start_stops() {
    let damage = |dir: &tempfile::TempDir| {
        let mut bytes = std::fs::read(journal(dir)).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(journal(dir), &bytes).unwrap();
    };
    let (dir, manager, _live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    seed(&manager, &[row(150)]);
    drop(manager);
    damage(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "control: the zone is stopped");
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "rows and no point"
    );

    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    damage(&dir);
    let (manager, live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert!(
        known(&manager).unwrap().rows.is_empty(),
        "no rows and no point"
    );
    let snapshot = live.snapshot();
    let stand_in = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    let zone = manager.snapshot_of(snapshot.revision).unwrap();
    let whole = zone
        .zones
        .iter()
        .find(|zone| zone.id() == &example())
        .unwrap();
    {
        let applying = manager.hold_applying().unwrap();
        let frame = zone::journal::Transaction::freeze(9, Serial::new(1), 300, [0; 16]);
        applying
            .locked()
            .times_queue_frames(&example(), (stand_in, whole), &[frame]);
    }
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "a stand-in gives no rows"
    );
}

/// A change of a setting keeps every row and moves the point in the store to the new revision, in
/// one statement, sharing the rows. Breaks: leave the point behind; copy the
/// rows.
#[test]
fn a_change_of_a_setting_moves_the_point_alone() {
    let (dir, manager, live) = ready();
    seed(&manager, &[row(150)]);
    let before = known(&manager).unwrap();
    generation(&manager, "note", note(), 300);
    let after = known(&manager).expect("still known");
    assert!(Arc::ptr_eq(&before.rows, &after.rows));
    let revision = live.snapshot().revision;
    assert_eq!(after.point.unwrap().revision, revision);
    drop(manager);
    assert_eq!(stored(&dir).unwrap().point.revision, revision);
}

/// A change with the server stopped: a change of a setting keeps every time at the next start (rule
/// 0 of the repair), a change of the records and a change with its undo leave the zone unrepaired.
/// Breaks: judge the revision of the point alone; judge the files of the last revision alone.
#[test]
fn a_start_judges_the_changes_made_with_the_server_stopped() {
    let records_path = "zones/example-test/records.zone";
    let offline = |dir: &tempfile::TempDir, name: &str, payload, now| {
        let offline = ConfigManager::open(&roots_of(dir)).unwrap();
        crate::command::hand_edit::uncheck_hand_edits();
        offline.submit(generation_of(name, payload), now).unwrap();
    };
    let (dir, manager, _live) = ready();
    seed(&manager, &[row(150)]);
    drop(manager);
    offline(&dir, "note", note(), UnixSeconds::new(300));
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        known(&manager).unwrap().rows.len(),
        1,
        "a setting keeps the time"
    );
    drop(manager);

    offline(
        &dir,
        "edit",
        replace(records_path, &format!("{ZONE_RECORDS}h IN A 192.0.2.5\n")),
        UnixSeconds::new(400),
    );
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "a change of records"
    );

    let (dir, manager, _live) = ready();
    seed(&manager, &[row(150)]);
    drop(manager);
    offline(
        &dir,
        "edit",
        replace(records_path, &format!("{ZONE_RECORDS}h IN A 192.0.2.5\n")),
        UnixSeconds::new(300),
    );
    offline(
        &dir,
        "undo",
        replace(records_path, ZONE_RECORDS),
        UnixSeconds::new(310),
    );
    let (manager, _live, _replayed) = restarted(&dir);
    manager.zones().start_record_times_as_a_start();
    assert_eq!(
        manager.locked_for_tests(|locked| locked.times_known(&example())),
        Some(None),
        "a change and its undo"
    );
}

/// A writer that panics under the lock stops the times of the process, so neither a zone it changed
/// nor a zone it made gets a time from a later change. Break: send only the zones known before the
/// panic unrepaired.
#[test]
fn a_writer_that_panics_stops_the_times() {
    let (_dir, manager, _live) = ready();
    seed(&manager, &[row(150)]);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _applying = manager.hold_applying().unwrap();
        panic!("a writer that fails, for a test");
    }));
    assert!(panicked.is_err());
    assert!(manager.locked_for_tests(|locked| locked.times_known(&example()).is_none()));
    generation(&manager, "note", note(), 300);
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(310))
        .unwrap();
    assert!(
        manager.locked_for_tests(|locked| locked.times_known(&example()).is_none()),
        "nothing comes back"
    );
    assert!(!manager.locked_for_tests(|locked| locked.times_ready()));
}

/// The digest of the files of a point follows the files of the zone: a change of one of them moves
/// it, and a change of a file outside the zone does not. Breaks: hash the paths alone; hash every
/// file of the revision.
#[test]
fn the_files_of_a_point_follow_the_files_of_the_zone() {
    let (_dir, manager, _live) = ready();
    let files = |manager: &ConfigManager| {
        manager.locked_for_tests(|locked| {
            locked
                .built_view()
                .unwrap()
                .times_point(&example())
                .unwrap()
                .files
        })
    };
    let first = files(&manager);
    generation(&manager, "note", note(), 300);
    assert_eq!(files(&manager), first, "a file outside the zone");
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "edit",
        replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}h IN A 192.0.2.5\n"),
        ),
        310,
    );
    assert_ne!(files(&manager), first, "a file of the zone");
}

/// A change that leaves the view as it was reads nothing and builds no view, as before the store.
/// Break: borrow the state to change at each drain.
#[test]
fn a_change_that_changes_nothing_builds_no_view() {
    let (_dir, manager, _live) = ready();
    manager
        .zones()
        .submit_update(command("u1", add("a", 9)), UnixSeconds::new(200))
        .unwrap();
    let before = manager.view.load_full().unwrap();
    let changes = manager.locked_for_tests(|locked| locked.zone_book().times_changes_for_tests());
    let again = manager
        .zones()
        .submit_update(command("u2", add("a", 9)), UnixSeconds::new(210))
        .unwrap();
    assert!(
        matches!(
            again,
            crate::command::journal::updates::UpdateDone::Unchanged
        ),
        "{again:?}"
    );
    assert!(Arc::ptr_eq(&before, &manager.view.load_full().unwrap()));
    assert_eq!(
        manager.locked_for_tests(|locked| locked.zone_book().times_changes_for_tests()),
        changes
    );
}

/// A change that moves the points of the times builds the view once: the drain builds it, and the
/// publish takes it up. Break: publish a view built again.
#[test]
fn a_change_of_a_setting_builds_one_view() {
    let (_dir, manager, _live) = ready();
    seed(&manager, &[row(150)]);
    let built = || super::super::view::VIEWS_BUILT.with(std::cell::Cell::get);
    let before = built();
    generation(&manager, "note", note(), 300);
    assert_eq!(built() - before, 1);
    assert_eq!(
        known(&manager).unwrap().rows.len(),
        1,
        "control: the point moved"
    );
}

/// A drain of a view that was lost, with nothing queued, takes no queue and so changes nothing
/// that a view counts. Breaks: take the queue where nothing is queued.
#[test]
fn a_drain_with_nothing_queued_leaves_the_count_of_changes_alone() {
    let (_dir, manager, _live) = ready();
    let applying = manager.hold_applying().unwrap();
    applying.locked().lose_view();
    let before = applying.locked().zone_book().times_changes_for_tests();
    applying.locked().times_drain();
    assert_eq!(
        applying.locked().zone_book().times_changes_for_tests(),
        before
    );
}
