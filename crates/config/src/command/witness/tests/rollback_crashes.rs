//! The crashes and the failed writes of a rollback that counts from the row (task 10b of
//! `01-serial-witness.md`, the crash table of the rollback in the plan of task 10). Each test
//! asserts the text that the running revision holds, the row, the journal, what serves and the
//! queue of moves.

use super::generation::{manager_rows, records_at, replaced, running};
use super::rollback::{lab_stop, path_of, rollback_bounds, running_revision};
use super::waits::lab_transactions;
use super::*;
use crate::command::CrashBefore;

/// The serial of the SOA of `lab-test` in the files of the revision that runs in `manager`.
fn running_serial(manager: &ConfigManager) -> String {
    String::from_utf8(
        manager.files_of(running_revision(manager)).unwrap()[&path_of("lab-test", "records.zone")]
            .0
            .clone(),
    )
    .unwrap()
}

/// The serial of the row of `lab.test` in the store of `dir`, with the server stopped.
fn lab_row(dir: &tempfile::TempDir) -> Option<u32> {
    row(&rows_of(dir), "lab.test").map(|row| row.serial)
}

/// A server whose `lab.test` served 1 and then 3, and the revision that holds it at 1.
fn served_three() -> (tempfile::TempDir, ConfigManager, Arc<Live>, u64) {
    let (dir, manager, live) = running(1);
    let at_one = running_revision(&manager);
    generation(
        &manager,
        "three",
        replaced(records_at("lab.test", 3, 9)),
        NOW + 10,
    );
    assert_eq!(served(&live, "lab-test").0, 3);
    (dir, manager, live, at_one)
}

/// The rollback of `manager` to `to` as command `back`, with the process crashing at `at`, and the
/// manager dropped as a crash leaves it.
fn crashed_back(manager: ConfigManager, at: CrashBefore, to: u64) {
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command("back", Payload::Rollback { to }),
            NOW + 20,
        )
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came at {at:?}");
    drop(manager);
}

/// A crash of a rollback after its stage, before its rows, after them and before its flip, or
/// after its flip, ends with one move. The start finishes the staged rollback, its gate writes the
/// row where the crash came before it, and the zone serves the moved serial 4, with no frame in a
/// journal. The rows on the disk after the crash are the control of where it came: the old row
/// before the rows, the moved one after them.
#[test]
fn a_crash_of_a_rollback_after_its_stage_ends_with_one_move() {
    for (at, left) in [
        (CrashBefore::Rows, 3),
        (CrashBefore::Flip, 4),
        (CrashBefore::UnmovedWarning, 4),
    ] {
        let (dir, manager, live, at_one) = served_three();
        drop(live);
        crashed_back(manager, at, at_one);
        assert_eq!(lab_row(&dir), Some(left), "{at:?}");
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{at:?}");
        let (serial, digest) = served(&live, "lab-test");
        assert_eq!(serial, 4, "{at:?}");
        assert!(running_serial(&manager).contains("(4 3600"), "{at:?}");
        assert_eq!(manager.run_serial_moves(NOW + 150), [], "{at:?}");
        drop(manager);
        let rows = rows_of(&dir);
        let lab = row(&rows, "lab.test").unwrap();
        assert_eq!(
            (lab.first, lab.serial, lab.digest),
            (1, 4, Some(digest)),
            "{at:?}"
        );
        assert_eq!(lab_transactions(&dir), [], "{at:?}");
    }
}

/// A crash after the rows of a rollback and before its flip, where the start cannot finish the
/// staged rollback because its directory lost a file, serves the old revision. Its zone at 3 is
/// behind the row at 4, so the start holds it, and its move serves 5: one extra serial, never one
/// behind.
#[test]
fn a_crash_of_a_rollback_that_the_start_cannot_finish_moves_once_more() {
    let (dir, manager, live, at_one) = served_three();
    drop(live);
    let staged = running_revision(&manager) + 1;
    crashed_back(manager, CrashBefore::Flip, at_one);
    assert_eq!(lab_row(&dir), Some(4));
    std::fs::remove_file(
        state_root(&dir)
            .join(crate::generation::DIRECTORY)
            .join(staged.to_string())
            .join("zones/lab-test/records.zone"),
    )
    .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(running_serial(&manager).contains("(3 3600"));
    assert!(lab_stop(&live).starts_with("witness: "));
    manager.run_serial_moves(NOW + 150);
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 5);
    drop(manager);
    assert_eq!(lab_row(&dir), Some(5));
    assert_eq!(lab_transactions(&dir), [(3, 5)]);
}

/// A write of the rows of a rollback that fails refuses the rollback, which a failed write of the
/// witness does to every generation (ADR-194 Decision 5): the old revision serves 3, and no zone
/// is stopped. Before its commit the row stays at 3. After its commit the row is on the disk at 4,
/// and the next rollback counts past it, to 5: one extra serial. The control is the first try of
/// each, which the seam does not touch.
#[test]
fn a_failed_write_of_the_rows_of_a_rollback_refuses_it_and_stops_nothing() {
    for after_commit in [false, true] {
        let (_dir, manager, live, at_one) = served_three();
        let revision = running_revision(&manager);
        {
            let witness = manager.witness_lock();
            let store = &witness.as_ref().unwrap().store;
            match after_commit {
                true => store.fail_next_write_after_commit(),
                false => store.fail_next_write(),
            }
        }
        let refused = manager.submit(
            crate::command::tests::command("back", Payload::Rollback { to: at_one }),
            NOW + 20,
        );
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(running_revision(&manager), revision, "{after_commit}");
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{after_commit}");
        assert_eq!(served(&live, "lab-test").0, 3, "{after_commit}");
        let left = if after_commit { 4 } else { 3 };
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(left),
            "{after_commit}"
        );
        generation(
            &manager,
            "again",
            Payload::Rollback { to: at_one },
            NOW + 30,
        );
        assert_eq!(served(&live, "lab-test").0, left + 1, "{after_commit}");
        assert_eq!(manager.run_serial_moves(NOW + 40), [], "{after_commit}");
    }
}

/// A zone that a rollback stops keeps the serial put back in its text, and serves nothing until
/// the process ends. A start after it, whether the rollback landed or a crash came before its
/// flip, judges the zone at that text against its row before it serves: it waits, and its move
/// serves past the row, 4, from a frame of its journal. It never serves 1, the serial put back.
#[test]
fn a_zone_that_a_rollback_stops_is_judged_by_the_next_start() {
    for crash in [false, true] {
        let (dir, manager, live, at_one) = served_three();
        rollback_bounds((u64::MAX, 1), || match crash {
            true => {
                drop(live);
                crashed_back(manager, CrashBefore::Flip, at_one);
            }
            false => {
                generation(&manager, "back", Payload::Rollback { to: at_one }, NOW + 20);
                assert!(lab_stop(&live).starts_with("witness: the rollback cannot write serial 4"));
                drop((manager, live));
            }
        });
        assert_eq!(lab_row(&dir), Some(3), "{crash}");
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert!(running_serial(&manager).contains("(1 3600"), "{crash}");
        let stop = lab_stop(&live);
        assert!(
            stop.starts_with("witness: zone lab-test serves serial 1"),
            "{crash}: {stop}"
        );
        manager.run_serial_moves(NOW + 150);
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{crash}");
        assert_eq!(served(&live, "lab-test").0, 4, "{crash}");
        drop(manager);
        assert_eq!(lab_row(&dir), Some(4), "{crash}");
        assert_eq!(lab_transactions(&dir), [(1, 4)], "{crash}");
    }
}
