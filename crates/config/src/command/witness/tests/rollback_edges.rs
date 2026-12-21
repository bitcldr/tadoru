//! The edges and the crashes of a rollback that counts from the row: a rollback with no witness
//! held, a row near its bound, and the crashes and the failed writes of the rows. Each crash test
//! asserts the text that the running revision holds, the row, the journal, what serves and the
//! queue of moves.

use super::generation::{manager_rows, records_at, replaced, running};
use super::waits::lab_transactions;
use super::*;
use crate::command::CrashBefore;
use dns_proto::Serial;
use tadoru_core::Revision;

/// The path of file `name` of zone `id`.
fn path_of(id: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{id}/{name}"))
}

/// The revision that runs in `manager`.
fn running_revision(manager: &ConfigManager) -> u64 {
    (manager.generations.current().unwrap().unwrap()).value()
}

/// Set the row of `apex`, in the store and in the memory of `manager`, to `change` of it, as the
/// store holds it with no rule of the table of transitions.
fn set_row(manager: &ConfigManager, apex: &str, change: impl FnOnce(&mut WitnessRow)) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let mut row = held.rows.get(&wire(apex)).unwrap().clone();
    change(&mut row);
    held.store.write_row_as_is(&row).unwrap();
    held.rows.insert(row.apex.clone(), row);
}

/// The `records.zone` of `lab-test` in the configuration root of `dir`.
fn root_records(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone")).unwrap()
}

/// The stop of `lab-test` as `live` serves it, which the test expects to be there.
fn lab_stop(live: &Live) -> String {
    stop_in(live, "lab-test")
        .flatten()
        .expect("the zone is stopped")
}

/// With no witness held, as the command line with the server stopped, a rollback of a deleted zone
/// keeps the serial put back, as a rollback did before the witness, and the next start judges it
/// before it serves: it waits for its move, and its move serves past the row. The control is
/// `a_rollback_after_a_delete_moves_past_the_row` of `rollbacks.rs`, where the process holds the
/// witness and the rollback moves the text.
#[test]
fn a_rollback_with_no_witness_held_leaves_the_judgment_to_the_next_start() {
    let (dir, manager, live) = running(1);
    drop(live);
    let at_one = running_revision(&manager);
    generation(
        &manager,
        "three",
        replaced(records_at("lab.test", 3, 9)),
        NOW + 10,
    );
    let gone = |name: &str| Payload::DeleteFile {
        path: path_of("lab-test", name),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
        NOW + 20,
    );
    drop(manager);
    offline(&dir, NOW + 30, |manager| {
        generation(
            manager,
            "back",
            Payload::Rollback {
                to: Revision::new(at_one),
            },
            NOW + 30,
        );
    });
    assert!(root_records(&dir).contains("(1 3600"));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(lab_stop(&live).starts_with("witness: "));
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 4);
    drop(manager);
}

/// A rollback past a row near the bound from its first serial moves to the row plus 1 where the
/// scheme gives a serial past that bound, as a move past a row does. Under `date`, a row
/// with F = 0xF4000000 and W = 1,000,000,000 has its next date past the bound, so a rollback of the
/// deleted zone serves 1,000,000,001, with no stop. The control: a row whose next date lies inside
/// the bound moves to that date.
#[test]
fn a_rollback_past_a_row_near_its_bound_moves_to_the_row_plus_one() {
    let date =
        zone::SerialScheme::Date.next(Serial::new(0), super::super::gate::system_time(NOW + 30));
    for (first, witness, moved) in [
        (0xF400_0000_u32, 1_000_000_000_u32, 1_000_000_001_u32),
        (1, 1_000_000_000, date.value()),
    ] {
        let (_dir, manager, live) = running(1);
        generation(
            &manager,
            "date",
            Payload::ReplaceFile {
                path: path_of("lab-test", "zone.toml"),
                content: String::from(
                    "name = \"lab.test\"\nkind = \"primary\"\nserial = \"date\"\n",
                ),
            },
            NOW + 5,
        );
        let at_date = running_revision(&manager);
        let gone = |name: &str| Payload::DeleteFile {
            path: path_of("lab-test", name),
        };
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
            NOW + 10,
        );
        set_row(&manager, "lab.test", |row| {
            row.first = Serial::new(first);
            row.serial = Serial::new(witness);
        });
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(at_date),
            },
            NOW + 30,
        );
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{first}");
        assert_eq!(served(&live, "lab-test").0, moved, "{first}");
    }
}

/// The serial of the SOA of `lab-test` in the files of the revision that runs in `manager`.
fn running_serial(manager: &ConfigManager) -> String {
    String::from_utf8(
        manager
            .files_of(Revision::new(running_revision(manager)))
            .unwrap()[&path_of("lab-test", "records.zone")]
            .0
            .clone(),
    )
    .unwrap()
}

/// The serial of the row of `lab.test` in the store of `dir`, with the server stopped.
fn lab_row(dir: &tempfile::TempDir) -> Option<u32> {
    row(&rows_of(dir), "lab.test").map(|row| row.serial.value())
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
            crate::command::tests::command(
                "back",
                Payload::Rollback {
                    to: Revision::new(to),
                },
            ),
            UnixSeconds::new(NOW + 20),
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
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 150)),
            [],
            "{at:?}"
        );
        drop(manager);
        let rows = rows_of(&dir);
        let lab = row(&rows, "lab.test").unwrap();
        assert_eq!(
            (lab.first, lab.serial, lab.digest),
            (Serial::new(1), Serial::new(4), Some(digest)),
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
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 150));
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 5);
    drop(manager);
    assert_eq!(lab_row(&dir), Some(5));
    assert_eq!(lab_transactions(&dir), [(3, 5)]);
}

/// A write of the rows of a rollback that fails refuses the rollback, which a failed write of the
/// witness does to every generation: the old revision serves 3, and no zone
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
            crate::command::tests::command(
                "back",
                Payload::Rollback {
                    to: Revision::new(at_one),
                },
            ),
            UnixSeconds::new(NOW + 20),
        );
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(running_revision(&manager), revision, "{after_commit}");
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{after_commit}");
        assert_eq!(served(&live, "lab-test").0, 3, "{after_commit}");
        let left = if after_commit { 4 } else { 3 };
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(Serial::new(left)),
            "{after_commit}"
        );
        generation(
            &manager,
            "again",
            Payload::Rollback {
                to: Revision::new(at_one),
            },
            NOW + 30,
        );
        assert_eq!(served(&live, "lab-test").0, left + 1, "{after_commit}");
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 40)),
            [],
            "{after_commit}"
        );
    }
}
