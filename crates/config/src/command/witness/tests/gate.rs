//! The serve gate at the start.

use super::*;
use dns_proto::Serial;
use state::WitnessWrite;

/// The records of `lab.test` at `serial`, with the host `ns` at `192.0.2.<host>`.
fn records(serial: u32, host: u8) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 300)\n\
         @ IN NS ns.lab.test.\nns IN A 192.0.2.{host}\n"
    )
}

/// Write the records of `lab.test` through a generation. The tests here write it with no witness
/// held ([`offline`]), as a command with the server stopped, so the gate of the next start judges
/// it: a generation of a process that holds the witness judges it itself.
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
        Some((Serial::new(1), Serial::new(1)))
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

    offline(&dir, NOW + 200, |manager| edit(manager, 1, 9, NOW + 200));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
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

/// A candidate ahead of its row writes the row before the publish, and serves. The control: the
/// same start with the write failing, through the seam, refuses the start: nothing is published,
/// and the row stays.
#[cfg(debug_assertions)]
#[test]
fn an_ahead_zone_writes_its_row_and_a_failed_write_refuses_the_start() {
    let dir = seeded();
    let before = rows_of(&dir);
    offline(&dir, NOW + 100, |manager| edit(manager, 5, 9, NOW + 100));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
        manager
            .witness_lock()
            .as_ref()
            .unwrap()
            .store
            .fail_next_write();
    });
    // The replay refuses the start, and its publish never comes.
    assert!(replayed.is_err());
    drop(live);
    drop(manager);
    assert_eq!(rows_of(&dir), before, "a failed write writes no row");

    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    let (serial, digest) = served(&live, "lab-test");
    assert_eq!(serial, 5);
    drop(manager);
    let rows = rows_of(&dir);
    let moved = row(&rows, "lab.test").unwrap();
    assert_eq!(
        (moved.first, moved.serial, moved.digest),
        (Serial::new(1), Serial::new(5), Some(digest))
    );
}

/// A candidate ahead of its row at or past 2^31 from its first serial stops its zone with
/// `witness-bound`, and writes no row. The row first moves ahead to 2^30, so the candidate is
/// ahead of it. The control: one serial less, the last inside the bound, serves and takes its
/// row.
///
/// The stop logs the line of a stop at the bound with its fields: the first serial 1 and
/// the candidate 2^31 + 1. The control logs no such line.
#[test]
fn a_candidate_past_the_bound_stops_its_zone() {
    for (serial, stops) in [(2_147_483_649, true), (2_147_483_648, false)] {
        let dir = seeded();
        offline(&dir, NOW + 50, |manager| {
            edit(manager, 1 << 30, 8, NOW + 50)
        });
        let (manager, _live, _witness, replayed) = started(&dir, NOW + 50, |_| {});
        replayed.unwrap();
        drop(manager);
        assert_eq!(
            row(&rows_of(&dir), "lab.test").map(|row| (row.first, row.serial)),
            Some((Serial::new(1), Serial::new(1 << 30)))
        );
        offline(&dir, NOW + 100, |manager| {
            edit(manager, serial, 9, NOW + 100)
        });
        let (dispatch, logs) = crate::testing::capture();
        let (manager, live, _witness, replayed) =
            tracing::dispatcher::with_default(&dispatch, || started(&dir, NOW + 100, |_| {}));
        let replayed = replayed.unwrap();
        let stop = stop_in(&live, "lab-test").unwrap();
        drop(manager);
        let held = row(&rows_of(&dir), "lab.test").map(|row| row.serial);
        let lines = super::bound_lines(&logs());
        assert_eq!(lines.len(), usize::from(stops), "{lines:?}");
        match stops {
            true => {
                super::holds_fields(
                    &lines[0],
                    &[
                        "zone=lab-test",
                        "apex=lab.test.",
                        "first=1",
                        "serial=2147483649",
                        "way_out=stop the server, and run `tadoru zone witness reset lab.test.`",
                    ],
                );
                assert!(
                    stop.as_deref().is_some_and(|reason| reason
                        .starts_with("witness-bound: zone lab-test serves serial 2147483649")),
                    "{stop:?}"
                );
                assert!(
                    replayed
                        .stopped
                        .iter()
                        .any(|(id, _)| id.as_str() == "lab-test")
                );
                assert_eq!(held, Some(Serial::new(1 << 30)));
            }
            false => {
                assert_eq!(stop, None);
                assert_eq!(held, Some(Serial::new(serial)));
            }
        }
    }
}

/// A frozen zone behind its row waits with the reason that names the bump, since a freeze holds
/// every writer. The control: the same zone thawed waits for its move, with no word of a bump.
#[test]
fn a_frozen_zone_behind_its_row_waits_for_the_bump() {
    for frozen in [true, false] {
        let dir = seeded();
        if frozen {
            let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
            manager
                .zones()
                .freeze(
                    &zone::ZoneId::new("lab-test").unwrap(),
                    crate::command::tests::id("freeze-1"),
                    (
                        crate::command::tests::by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(NOW + 50),
                )
                .unwrap();
        }
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut ahead = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
        ahead.serial = Serial::new(6);
        store.record(&[WitnessWrite::Import(ahead)]).unwrap();
        drop(store);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "lab-test").unwrap().unwrap();
        drop(manager);
        assert!(
            stop.starts_with("witness: zone lab-test serves serial 1"),
            "{stop}"
        );
        assert_eq!(
            stop.contains("tadoru zone thaw lab-test --serial-bump"),
            frozen,
            "{stop}"
        );
    }
}

/// A zone that another stop holds is not judged: the stop of its journal holds it, and the gate
/// adds no wait and writes no row. The control: the same zone with its journal whole waits.
#[test]
fn a_zone_that_another_stop_holds_is_not_judged() {
    for damaged in [true, false] {
        let dir = seeded();
        offline(&dir, NOW + 100, |manager| edit(manager, 1, 9, NOW + 100));
        let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        // A file in place of a journal that no ledger names stops the zone for its journal.
        let id = zone::ZoneId::new("lab-test").unwrap();
        drop(manager);
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let before = store.read_all().unwrap();
        drop(store);
        if damaged {
            let path = state_root(&dir)
                .join(crate::ZONES_DIR)
                .join("lab-test")
                .join(zone_store::journal::FILE);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"not a journal").unwrap();
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        let replayed = replayed.unwrap();
        let stop = stop_in(&live, id.as_str()).unwrap().unwrap();
        let waits = manager.witness_wait_of(&id).is_some();
        drop(manager);
        assert_eq!(waits, !damaged, "{stop}");
        assert_eq!(
            replayed.stopped.iter().any(|(stopped, _)| *stopped == id),
            damaged
        );
        assert_eq!(
            stop.starts_with("witness: zone lab-test"),
            !damaged,
            "{stop}"
        );
        assert_eq!(rows_of(&dir), before);
    }
}

/// A freeze takes no zone that waits for its move, and names the wait. The control: a zone of the
/// same start with no wait takes its freeze.
#[test]
fn a_freeze_refuses_a_zone_that_waits() {
    let dir = seeded();
    offline(&dir, NOW + 100, |manager| edit(manager, 1, 9, NOW + 100));
    let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let id = zone::ZoneId::new("lab-test").unwrap();
    let refused = manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-2"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 150),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("the zone waits for the serial witness"),
        "{refused}"
    );
    assert!(manager.witness_wait_of(&id).is_some());
    manager
        .zones()
        .freeze(
            &zone::ZoneId::new("example-test").unwrap(),
            crate::command::tests::id("freeze-3"),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 160),
        )
        .unwrap();
}

/// A generation of the process keeps a zone that waits stopped, with its reason, so no publish
/// serves it unjudged. The control: the zone that the generation adds, with no wait, serves.
#[test]
fn a_generation_keeps_a_zone_that_waits_stopped() {
    let dir = seeded();
    offline(&dir, NOW + 100, |manager| edit(manager, 1, 9, NOW + 100));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let waiting = stop_in(&live, "lab-test").unwrap();
    assert!(waiting.is_some());
    add_zone(&manager, "other", 4, NOW + 150);
    assert_eq!(stop_in(&live, "lab-test"), Some(waiting));
    assert_eq!(stop_in(&live, "other-test"), Some(None));
}

/// The prune of a journal leaves a zone that waits for its move held, in each check of its plans,
/// so the head of the wait stays the head of the file. The zone has a journal that is due for a
/// prune, and its row is moved ahead of it by hand, so the start makes it wait. The control: the
/// same zone with its row as the start wrote it does not wait, and its prune is due.
#[test]
fn the_prune_of_a_journal_leaves_a_waiting_zone_held() {
    for waits in [true, false] {
        let (dir, manager, _live, _journal) =
            crate::command::journal::updates::tests::due_for_a_prune();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        if waits {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let mut ahead = row(&store.read_all().unwrap(), "example.test")
                .unwrap()
                .clone();
            ahead.serial = ahead.serial.plus(5);
            store.record(&[WitnessWrite::Import(ahead)]).unwrap();
        }
        let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        assert_eq!(manager.witness_wait_of(&id).is_some(), waits);
        assert_eq!(manager.prune_leaves_for_tests(&id), waits);
    }
}
