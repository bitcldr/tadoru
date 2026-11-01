//! The rollback counts from the row of the apex put back (task 10a of `01-serial-witness.md`,
//! ADR-194 Decision 7).

use super::generation::{manager_rows, records_at, replaced, running};
use super::*;

/// The path of file `name` of zone `id`.
pub(super) fn path_of(id: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("zones/{id}/{name}"))
}

/// The revision that runs in `manager`.
pub(super) fn running_revision(manager: &ConfigManager) -> u64 {
    manager.generations.current().unwrap().unwrap()
}

/// Set the row of `apex`, in the store and in the memory of `manager`, to `change` of it, as the
/// store holds it with no rule of the table of transitions.
pub(super) fn set_row(manager: &ConfigManager, apex: &str, change: impl FnOnce(&mut WitnessRow)) {
    let mut witness = manager.witness_lock();
    let held = witness.as_mut().unwrap();
    let mut row = held.rows.get(&wire(apex)).unwrap().clone();
    change(&mut row);
    held.store.write_row_as_is(&row).unwrap();
    held.rows.insert(row.apex.clone(), row);
}

/// The `records.zone` of `lab-test` in the configuration root of `dir`.
pub(super) fn root_records(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone")).unwrap()
}

/// Run `body` with the bounds of one file and of the set that a rollback moves serials in lowered
/// to `bounds`.
pub(super) fn rollback_bounds<T>(bounds: (u64, u64), body: impl FnOnce() -> T) -> T {
    crate::command::rollback::LOWERED.with(|lowered| lowered.set(Some(bounds)));
    let ran = body();
    crate::command::rollback::LOWERED.with(|lowered| lowered.set(None));
    ran
}

/// A rollback that brings back a zone deleted since counts from the row of its apex: the zone
/// served 3, was deleted, and comes back at 1, so it serves 4, its row holds 4, and the
/// configuration root holds 4. The control: a row behind the serial put back keeps it, and the
/// gate writes its row.
#[test]
fn a_rollback_after_a_delete_moves_past_the_row() {
    for behind in [false, true] {
        let (dir, manager, live) = running(1);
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
        assert_eq!(stop_in(&live, "lab-test"), None);
        if behind {
            set_row(&manager, "lab.test", |row| {
                row.first = 0;
                row.serial = 0;
            });
        }
        generation(&manager, "back", Payload::Rollback { to: at_one }, NOW + 30);
        let serial = if behind { 1 } else { 4 };
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "behind {behind}");
        assert_eq!(served(&live, "lab-test").0, serial, "behind {behind}");
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(serial),
            "behind {behind}"
        );
        assert!(
            root_records(&dir).contains(&format!("({serial} 3600")),
            "behind {behind}"
        );
    }
}

/// The row joins the served serials, and the rollback counts from the one that is ahead of the
/// others: a row ahead of the live zone gives the serial after the row, and a stale row behind the
/// live zone gives the serial after the live zone (WR-P09). The control: the row at the live zone
/// gives the serial after both. Each serial is ahead of every served one.
#[test]
fn a_rollback_counts_from_the_served_serial_that_is_ahead_of_the_others() {
    for (witness, moved) in [(3, 4), (9, 10), (2, 4)] {
        let (_dir, manager, live) = running(1);
        let at_one = running_revision(&manager);
        generation(
            &manager,
            "three",
            replaced(records_at("lab.test", 3, 9)),
            NOW + 10,
        );
        set_row(&manager, "lab.test", |row| row.serial = witness);
        generation(&manager, "back", Payload::Rollback { to: at_one }, NOW + 20);
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "row {witness}");
        assert_eq!(served(&live, "lab-test").0, moved, "row {witness}");
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
            Some((1, moved)),
            "row {witness}"
        );
        // One move: the rollback moved the text, and the gate judged it ahead, so it moved
        // nothing again.
        let record = manager
            .recorded_generation(running_revision(&manager))
            .unwrap()
            .unwrap();
        assert_eq!(record.moves, [], "row {witness}");
    }
}

/// The serial put back stays at the serial of the row only where the digest of the row is the
/// digest of the records put back, in its version. A row with an older version of the digest, and
/// a row with no digest, as a `raise` writes, move it once. The control: the row as the gate wrote
/// it keeps the serial, and writes no row.
#[test]
fn a_rollback_at_the_serial_of_the_row_keeps_it_only_with_its_digest() {
    for (case, moved) in [("same", 5), ("version", 6), ("no digest", 6)] {
        let (_dir, manager, live) = running(5);
        let at_five = running_revision(&manager);
        generation(
            &manager,
            "note",
            Payload::CreateFile {
                path: std::path::PathBuf::from("notes/a.md"),
                content: String::from("a note\n"),
            },
            NOW + 10,
        );
        match case {
            "version" => set_row(&manager, "lab.test", |row| {
                row.digest_version = zone::ContentDigest::VERSION - 1;
            }),
            "no digest" => set_row(&manager, "lab.test", |row| row.digest = None),
            _ => {}
        }
        let current = manager.generations.current().unwrap();
        let files = manager.files_of(at_five).unwrap();
        let notes = manager.rollback_serials(files, current, NOW + 20).1;
        assert_eq!(
            notes.iter().any(|note| matches!(
                note,
                crate::command::rollback::SerialNote::PastRow {
                    witness: 5,
                    to: 6,
                    ..
                }
            )),
            moved == 6,
            "{case}: {notes:?}"
        );
        generation(
            &manager,
            "back",
            Payload::Rollback { to: at_five },
            NOW + 20,
        );
        assert_eq!(served(&live, "lab-test").0, moved, "{case}");
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(moved),
            "{case}"
        );
    }
}

/// A rollback past a row near the bound from its first serial moves to the row plus 1 where the
/// scheme gives a serial past that bound, as a move past a row does (WR-A02). Under `date`, a row
/// with F = 0xF4000000 and W = 1,000,000,000 has its next date past the bound, so a rollback of the
/// deleted zone serves 1,000,000,001, with no stop. The control: a row whose next date lies inside
/// the bound moves to that date.
#[test]
fn a_rollback_past_a_row_near_its_bound_moves_to_the_row_plus_one() {
    let date = zone::SerialScheme::Date.next(0, super::super::gate::system_time(NOW + 30));
    for (first, witness, moved) in [
        (0xF400_0000_u32, 1_000_000_000_u32, 1_000_000_001_u32),
        (1, 1_000_000_000, date),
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
            row.first = first;
            row.serial = witness;
        });
        generation(
            &manager,
            "back",
            Payload::Rollback { to: at_date },
            NOW + 30,
        );
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{first}");
        assert_eq!(served(&live, "lab-test").0, moved, "{first}");
    }
}

/// The head of the journal that the running revision marks counts as a served serial: a dynamic
/// zone whose update moved its head to 2 while its row stays at 1, since no journal writer writes
/// the row before task 11, is put back at the serial after the head, 3. The control: with no
/// update, the zone put back is the zone that its row holds, and it keeps 1.
#[test]
fn a_journal_head_ahead_of_the_row_gives_the_serial_after_the_head() {
    for (updated, moved) in [(true, 3), (false, 1)] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let at_one = running_revision(&manager);
        if updated {
            manager
                .submit_update(command("u1", add("a", 1)), NOW + 5)
                .unwrap();
        }
        generation(
            &manager,
            "note",
            Payload::CreateFile {
                path: std::path::PathBuf::from("notes/a.md"),
                content: String::from("a note\n"),
            },
            NOW + 10,
        );
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(1),
            "{updated}"
        );
        let (files, _notes) = manager.rollback_serials(
            manager.files_of(at_one).unwrap(),
            manager.generations.current().unwrap(),
            NOW + 20,
        );
        let text =
            String::from_utf8(files[&path_of("example-test", "records.zone")].0.clone()).unwrap();
        assert!(
            text.contains(&format!("( {moved} 3600")),
            "{updated}: {text}"
        );
    }
}
