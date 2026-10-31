//! The rollback against the serial witness (task 10 of `01-serial-witness.md`, ADR-304).
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::generation::{manager_rows, records_at, replaced, running};
use super::*;

/// The running revision of `manager`.
fn current(manager: &ConfigManager) -> u64 {
    manager.generations.current().unwrap().unwrap()
}

/// The `records.zone` of zone `id` in the running revision of `manager`.
fn running_text(manager: &ConfigManager, id: &str) -> String {
    let files = manager.files_of(current(manager)).unwrap();
    let path = std::path::PathBuf::from(format!("zones/{id}/records.zone"));
    String::from_utf8(files[&path].0.clone()).unwrap()
}

/// The deletion of the two files of `lab-test`.
fn delete_lab() -> Payload {
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
    };
    Payload::Batch(vec![gone("zone.toml"), gone("records.zone")])
}

/// A rollback after a delete of the zone counts past the row of its apex (case B). `lab.test`
/// served 40, then 41, and was deleted. The rollback puts back its revision at 40, and the zone
/// serves 42, which its row and the configuration root hold. The control: the same history in a
/// process that holds no witness, as a command of the command line with the server stopped,
/// keeps 40, as phase 09 did.
#[test]
fn a_rollback_after_a_delete_moves_past_the_row() {
    let (dir, manager, live) = running(40);
    let at_forty = current(&manager);
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 41, 8)),
        NOW + 10,
    );
    generation(&manager, "delete", delete_lab(), NOW + 20);
    assert_eq!(stop_in(&live, "lab-test"), None);
    generation(
        &manager,
        "back",
        Payload::Rollback { to: at_forty },
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 42);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((40, 42))
    );
    assert!(running_text(&manager, "lab-test").contains("(42 3600"));
    assert!(
        std::fs::read_to_string(dir.path().join("config/zones/lab-test/records.zone"))
            .unwrap()
            .contains("(42 3600")
    );

    let (_dir, manager, _live) = serving();
    add_zone(&manager, "lab", 40, NOW);
    let at_forty = current(&manager);
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 41, 8)),
        NOW + 10,
    );
    generation(&manager, "delete", delete_lab(), NOW + 20);
    generation(
        &manager,
        "back",
        Payload::Rollback { to: at_forty },
        NOW + 30,
    );
    assert!(running_text(&manager, "lab-test").contains("(40 3600"));
}

/// A rollback that puts back an apex that the zone no longer serves counts from the row of that
/// apex (ADR-304). `lab-test` served `lab.test` at 40 and 41, then moved to `other.test` and served
/// 9000 there. The rollback to its revision at 40 serves `lab.test` at 42: the serials of
/// `other.test` are of another apex. The control: a process that holds no witness keeps 40 and
/// warns, as phase 09 did.
#[test]
fn a_rollback_that_puts_back_an_apex_counts_from_its_row() {
    let moved = || {
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/lab-test/zone.toml"),
                content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
            },
            replaced(records_at("other.test", 9000, 8)),
        ])
    };
    let (_dir, manager, live) = running(40);
    let at_forty = current(&manager);
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 41, 8)),
        NOW + 10,
    );
    generation(&manager, "move", moved(), NOW + 20);
    assert_eq!(served(&live, "lab-test").0, 9000);
    generation(
        &manager,
        "back",
        Payload::Rollback { to: at_forty },
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 42);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(42)
    );

    let (_dir, manager, _live) = serving();
    add_zone(&manager, "lab", 40, NOW);
    let at_forty = current(&manager);
    generation(
        &manager,
        "edit",
        replaced(records_at("lab.test", 41, 8)),
        NOW + 10,
    );
    generation(&manager, "move", moved(), NOW + 20);
    generation(
        &manager,
        "back",
        Payload::Rollback { to: at_forty },
        NOW + 30,
    );
    assert!(running_text(&manager, "lab-test").contains("(40 3600"));
}

/// A rollback counts past every zone that serves its apex now, whatever its id (W10-001). Zone
/// `a-test` served `example.test` at 40 and 41, and moved to `away.test`. Zone `example-test` then
/// served `example.test` at 42 and took an update to 43. Until task 11 an update writes no row, so
/// the row stays at 42. The rollback to the revision where `a-test` served 41 removes
/// `example-test`, and `a-test` serves 44: past the 43 that the apex served under another id. The
/// control: with no update, the apex served 42, and `a-test` serves 43.
#[test]
fn a_rollback_counts_past_every_zone_that_serves_its_apex() {
    for updated in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let file = |id: &str, name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
            content,
        };
        let gone = |name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        };
        generation(
            &manager,
            "a-at-x",
            Payload::Batch(vec![
                gone("zone.toml"),
                gone("records.zone"),
                file(
                    "a-test",
                    "zone.toml",
                    String::from("name = \"example.test\"\nkind = \"primary\"\n"),
                ),
                file("a-test", "records.zone", records_at("example.test", 40, 8)),
            ]),
            NOW + 10,
        );
        let a_edit = |serial: u32, apex: &str| Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/a-test/records.zone"),
            content: records_at(apex, serial, 8),
        };
        generation(&manager, "a-41", a_edit(41, "example.test"), NOW + 20);
        let at_forty_one = current(&manager);
        generation(
            &manager,
            "a-away",
            Payload::Batch(vec![
                Payload::ReplaceFile {
                    path: std::path::PathBuf::from("zones/a-test/zone.toml"),
                    content: String::from("name = \"away.test\"\nkind = \"primary\"\n"),
                },
                a_edit(5, "away.test"),
            ]),
            NOW + 30,
        );
        generation(
            &manager,
            "b-at-x",
            Payload::Batch(vec![
                file(
                    "example-test",
                    "zone.toml",
                    crate::command::tests::ZONE_META.to_owned(),
                ),
                file(
                    "example-test",
                    "records.zone",
                    records_at("example.test", 42, 8),
                ),
            ]),
            NOW + 40,
        );
        assert_eq!(served(&live, "example-test").0, 42);
        if updated {
            manager
                .submit_update(command("u1", add("a", 1)), NOW + 50)
                .unwrap();
            assert_eq!(served(&live, "example-test").0, 43);
        }
        generation(
            &manager,
            "back",
            Payload::Rollback { to: at_forty_one },
            NOW + 60,
        );
        assert_eq!(stop_in(&live, "example-test"), None);
        assert_eq!(stop_in(&live, "a-test"), Some(None));
        let expected = if updated { 44 } else { 43 };
        assert_eq!(served(&live, "a-test").0, expected, "updated: {updated}");
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(expected)
        );
    }
}

/// A rollback after a delete of a zone that kept its journal counts from the row alone, not from
/// that journal (R-W102-001). The journal names the id of the zone and not which zone of that id
/// wrote it, so it does not tell which apex its serials belong to. `example.test` took an update to
/// 2, which an update of this build writes into no row. The zone is deleted, its journal stays, and
/// the rollback to its revision at 1 serves 1 again: the limit before task 11 that ADR-304 and case
/// B of `08-zone-defaults.md` name. Where the row holds 2, as the update writes it from task 11 on
/// (the test writes it by hand), the gate moves the zone past it to 3, with no `SerialMove`.
#[test]
fn a_rollback_of_a_zone_with_a_kept_journal_counts_from_its_row_alone() {
    for ahead in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let with_zone = current(&manager);
        manager
            .submit_update(command("u1", add("a", 1)), NOW + 10)
            .unwrap();
        if ahead {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let mut row = held.rows.get(&wire("example.test")).unwrap().clone();
            row.serial = 2;
            held.store
                .record(&[state::WitnessWrite::Import(row.clone())])
                .unwrap();
            held.rows.insert(row.apex.clone(), row);
        }
        let gone = |name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        };
        generation(
            &manager,
            "delete",
            Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
            NOW + 20,
        );
        assert!(
            state_root(&dir)
                .join("zones/example-test")
                .join(crate::journal::FILE)
                .exists()
        );
        generation(
            &manager,
            "back",
            Payload::Rollback { to: with_zone },
            NOW + 30,
        );
        let expected = if ahead { 3 } else { 1 };
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        assert_eq!(served(&live, "example-test").0, expected, "ahead: {ahead}");
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(expected)
        );
        assert!(
            running_text(&manager, "example-test").contains(&format!("( {expected} 3600")),
            "{}",
            running_text(&manager, "example-test")
        );
        assert_eq!(manager.run_serial_moves(NOW + 40), []);
    }
}
