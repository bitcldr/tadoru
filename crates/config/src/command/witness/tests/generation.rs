//! The serve gate of a generation (task 9 of `01-serial-witness.md`).

use super::*;

/// The files of a zone `id` at `apex` with serial `serial`, and the host `ns` at
/// `192.0.2.<host>`, as one batch that makes it.
fn zone_files(id: &str, apex: &str, serial: u32, host: u8) -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        content,
    };
    Payload::Batch(vec![
        file(
            "zone.toml",
            format!("name = \"{apex}\"\nkind = \"primary\"\n"),
        ),
        file("records.zone", records_at(apex, serial, host)),
    ])
}

/// The records of `apex` at `serial`, with the host `ns` at `192.0.2.<host>`.
pub(super) fn records_at(apex: &str, serial: u32, host: u8) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ({serial} 3600 600 604800 300)\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.{host}\n"
    )
}

/// A change of the records of `lab-test` to `text`, as a hand edit makes it.
pub(super) fn replaced(text: String) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/lab-test/records.zone"),
        content: text,
    }
}

/// A started server whose witness holds `lab.test` at its first and last serial `serial`, with
/// the manager that holds the witness.
pub(super) fn running(serial: u32) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "lab", serial, 110);
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((serial, serial))
    );
    (dir, manager, live)
}

/// The rows of the store that `manager` holds, read from the disk.
pub(super) fn manager_rows(manager: &ConfigManager) -> state::WitnessRows {
    manager
        .witness_lock()
        .as_ref()
        .unwrap()
        .store
        .read_all()
        .unwrap()
}

/// A generation that makes a zone at an apex with no row writes the row of its serial and its
/// digest, and serves. The control: a generation that changes another file judges no zone, so a
/// row that the memory holds behind the zone that serves is not written again. The row is set
/// back in memory alone, where only a judgment would meet it.
#[test]
fn a_generation_writes_the_row_of_a_new_apex_and_judges_no_other_zone() {
    let (_dir, manager, live) = running(1);
    let lab = wire("lab.test");
    let stored = row(&manager_rows(&manager), "lab.test").cloned().unwrap();
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let behind = held.rows.get_mut(&lab).unwrap();
        behind.serial = 0;
        behind.first = 0;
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
        row(&manager_rows(&manager), "lab.test"),
        Some(&stored),
        "an unchanged zone is not judged"
    );
    generation(
        &manager,
        "new",
        zone_files("new-test", "new.test", 7, 9),
        NOW + 20,
    );
    assert_eq!(stop_in(&live, "new-test"), Some(None));
    let (serial, digest) = served(&live, "new-test");
    let rows = manager_rows(&manager);
    let new = row(&rows, "new.test").unwrap();
    assert_eq!(
        (
            serial,
            new.first,
            new.serial,
            new.digest,
            new.zone_id.as_deref()
        ),
        (7, 7, 7, Some(digest), Some("new-test"))
    );
}

/// A zone made again under another id at an apex that served 40 waits for its serial to move
/// past 40, serves nothing until then, and the move serves 41. The control: the zone at a new
/// apex of the test above serves its own serial at once.
#[test]
fn a_zone_made_again_under_another_id_counts_past_its_old_row() {
    let (_dir, manager, live) = running(40);
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/lab-test/{name}")),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
        NOW + 10,
    );
    assert_eq!(stop_in(&live, "lab-test"), None);
    generation(
        &manager,
        "again",
        zone_files("again-test", "lab.test", 1, 9),
        NOW + 20,
    );
    let waiting = stop_in(&live, "again-test").unwrap();
    assert!(
        waiting
            .as_deref()
            .is_some_and(|reason| reason.contains("past the serial 40")),
        "{waiting:?}"
    );
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(40),
        "a wait writes no row"
    );
    manager.run_serial_moves(NOW + 30);
    assert_eq!(stop_in(&live, "again-test"), Some(None));
    assert_eq!(served(&live, "again-test").0, 41);
}

/// An edit that jumps the serial ahead of its row to 2^31 past the first serial is refused, and
/// names a serial to write inside the bound. The row first moves to 2^30, so the edit is ahead of
/// it. The control: one less, the last serial inside the bound, serves and takes its row.
#[test]
fn an_edit_past_the_bound_is_refused_with_a_serial_to_write() {
    let (_dir, manager, live) = running(1);
    generation(
        &manager,
        "half",
        replaced(records_at("lab.test", 1 << 30, 9)),
        NOW + 5,
    );
    let past = manager.submit(
        crate::command::tests::command("past", replaced(records_at("lab.test", (1 << 31) + 1, 8))),
        NOW + 10,
    );
    let refusal = past.unwrap_err().to_string();
    assert!(
        refusal.contains("2^31 from its first serial 1")
            && refusal.contains(&format!("such as {}", (1 << 30) + 1)),
        "{refusal}"
    );
    assert_eq!(served(&live, "lab-test").0, 1 << 30);
    generation(
        &manager,
        "inside",
        replaced(records_at("lab.test", 1 << 31, 8)),
        NOW + 20,
    );
    assert_eq!(served(&live, "lab-test").0, 1 << 31);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((1, 1 << 31))
    );
}
