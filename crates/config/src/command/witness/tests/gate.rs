//! The serve gate at the start (task 8b of `01-serial-witness.md`).

use super::*;

/// The records of `lab.test` at `serial`, with the host `ns` at `192.0.2.<host>`.
fn records(serial: u32, host: u8) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 300)\n\
         @ IN NS ns.lab.test.\nns IN A 192.0.2.{host}\n"
    )
}

/// Write the records of `lab.test` through a generation, as a hand edit with the server
/// stopped that the reconcile of the next start adopts. The generation path does not judge it
/// yet (task 9), so the gate of the start does.
fn edit(manager: &ConfigManager, serial: u32, host: u8, now: i64) {
    generation(
        manager,
        &format!("edit-{serial}-{host}-{now}"),
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/lab-test/records.zone"),
            content: records(serial, host),
        },
        now,
    );
}

/// A first start of `lab.test`, a zone that takes no update, which seeds its row at serial 1, and
/// gives the dir.
fn seeded() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "lab", 1, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    assert_eq!(
        row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
        Some((1, 1))
    );
    dir
}

/// A start with nothing changed judges `Same`: no row is written, and the zone serves. The
/// control: a record changed with the serial kept is held stopped by its wait, and its row stays
/// as it was.
#[test]
fn a_start_with_nothing_changed_writes_no_row_and_a_changed_zone_waits() {
    let dir = seeded();
    let before = rows_of(&dir);
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    drop(manager);
    assert_eq!(rows_of(&dir), before, "nothing changed writes no row");

    let (manager, live, _witness, replayed) =
        started(&dir, NOW + 200, |manager| edit(manager, 1, 9, NOW + 200));
    replayed.unwrap();
    assert_eq!(
        stop_in(&live, "lab-test"),
        Some(Some(String::from(
            "witness: zone lab-test serves serial 1, and its serial moves past the serial 1 \
             that it served before the zone serves"
        )))
    );
    drop(manager);
    assert_eq!(rows_of(&dir), before, "a wait writes no row");
}
