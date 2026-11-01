//! The rollback counts from the row of the apex put back, and its four cases that kept a serial stop
//! the zone (task 10a of `01-serial-witness.md`, ADR-194 Decision 7).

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

/// The stop of `lab-test` as `live` serves it, which the test expects to be there.
pub(super) fn lab_stop(live: &Live) -> String {
    stop_in(live, "lab-test")
        .flatten()
        .expect("the zone is stopped")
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
        let notes = manager.rollback_serials(files, current, NOW + 20).1.notes;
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

/// No served serial is ahead of the others: a rollback whose text cannot take its serial left the
/// zone with its files at 5 + 2^31, and the row of its apex holds 5, which is 2^31 from it. After a
/// restart, which holds the zone stopped for its move, the next rollback, to the revision at 5,
/// stops the zone with the served serials and the restart, writes no row and leaves its text at
/// 5. The control: with the first revision at 6, both rollbacks move, and the zone serves past
/// each serial.
#[test]
fn a_rollback_with_no_order_among_the_served_serials_stops_the_zone() {
    for far in [5 + (1 << 31), 6] {
        let (dir, manager, _live) = serving();
        add_zone(&manager, "lab", far, 100);
        let at_far = running_revision(&manager);
        generation(
            &manager,
            "five",
            replaced(records_at("lab.test", 5, 9)),
            110,
        );
        let at_five = running_revision(&manager);
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        rollback_bounds((u64::MAX, 1), || {
            generation(&manager, "far", Payload::Rollback { to: at_far }, NOW + 10);
        });
        let first = stop_in(&live, "lab-test").unwrap();
        match far {
            6 => assert_eq!(first, None, "{far}"),
            _ => assert!(
                first
                    .as_deref()
                    .is_some_and(|stop| stop.starts_with("witness: the rollback cannot write")),
                "{first:?}"
            ),
        }
        drop((manager, live));
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let before = manager_rows(&manager);
        generation(
            &manager,
            "back",
            Payload::Rollback { to: at_five },
            NOW + 110,
        );
        if far == 6 {
            assert_eq!(stop_in(&live, "lab-test"), Some(None));
            assert_eq!(served(&live, "lab-test").0, 7);
            continue;
        }
        let stop = lab_stop(&live);
        assert!(
            stop.starts_with("witness: the rollback puts zone lab-test back at serial 5")
                && stop.contains(&format!("({far}, {far}, 5)"))
                && stop.contains("Restart the server")
                && stop.contains("past 5 where it is not ahead of it"),
            "{stop}"
        );
        assert_eq!(manager_rows(&manager), before);
        let text = String::from_utf8(
            manager.files_of(running_revision(&manager)).unwrap()
                [&path_of("lab-test", "records.zone")]
                .0
                .clone(),
        )
        .unwrap();
        assert!(text.contains("(5 3600"), "{text}");
        drop(manager);
    }
}

/// A rollback that puts a zone back at another apex than the running revision serves it at stops
/// the zone (Q1), and changes neither row: the row of the apex put back is read, never the row of
/// the running apex (WR-P01). A zone beside it that the rollback moves serves past its row, so the
/// stop of one zone refuses nothing (WR-P10). The control: the same rollback at the same apex
/// counts from the row of that apex, 3, and serves 4, not past the 50 of the other apex.
#[test]
fn a_rollback_over_another_apex_stops_the_zone_alone() {
    for moved_apex in [true, false] {
        let (_dir, manager, live) = running(1);
        add_zone(&manager, "oth", 1, NOW + 1);
        let before = running_revision(&manager);
        generation(
            &manager,
            "three",
            Payload::Batch(vec![
                replaced(records_at("lab.test", 3, 9)),
                Payload::ReplaceFile {
                    path: path_of("oth-test", "records.zone"),
                    content: records_at("oth.test", 3, 9),
                },
            ]),
            NOW + 10,
        );
        add_zone(&manager, "far", 50, NOW + 11);
        if moved_apex {
            generation(
                &manager,
                "apex",
                Payload::ReplaceFile {
                    path: path_of("lab-test", "zone.toml"),
                    content: String::from("name = \"other.test\"\nkind = \"primary\"\n"),
                },
                NOW + 12,
            );
            assert_eq!(stop_in(&live, "lab-test"), Some(None));
            // The row of the running apex lies far from the row of the apex put back, so the way
            // out names the one that counts (WR-A05).
            set_row(&manager, "other.test", |row| row.serial = 50);
        }
        let rows = manager_rows(&manager);
        generation(&manager, "back", Payload::Rollback { to: before }, NOW + 20);
        assert_eq!(stop_in(&live, "oth-test"), Some(None), "{moved_apex}");
        assert_eq!(served(&live, "oth-test").0, 4, "{moved_apex}");
        match moved_apex {
            true => {
                let stop = lab_stop(&live);
                assert!(
                    stop.starts_with("witness: the rollback puts zone lab-test back at lab.test")
                        && stop.contains("serves it at other.test")
                        && stop.contains("past 3 where it is not ahead of it")
                        && !stop.contains("past 50"),
                    "{stop}"
                );
                let after = manager_rows(&manager);
                for apex in ["lab.test", "other.test", "far.test"] {
                    assert_eq!(row(&after, apex), row(&rows, apex), "{apex}");
                }
            }
            false => {
                assert_eq!(stop_in(&live, "lab-test"), Some(None));
                assert_eq!(served(&live, "lab-test").0, 4);
            }
        }
    }
}

/// A rollback whose text cannot take its new serial inside the bounds stops the zone, and lands.
/// A stop of the row comes first, with its own way out: a fenced row, a row past the bound, an
/// apex with no row in a lost history, and an apex whose row the seed of a first start owes keep
/// their stop, and the stop of the rollback does not replace it (WR-P08, WR-A07). The control: the
/// bounds as they are move the zone.
#[test]
fn a_rollback_whose_text_does_not_fit_stops_the_zone_after_the_stops_of_its_row() {
    for case in ["fits", "unwritten", "fenced", "past", "lost", "seed"] {
        let (_dir, manager, live) = running(1);
        let at_one = running_revision(&manager);
        generation(
            &manager,
            "three",
            replaced(records_at("lab.test", 3, 9)),
            NOW + 10,
        );
        match case {
            "fenced" => set_row(&manager, "lab.test", |row| row.state = WitnessState::Fenced),
            "past" => set_row(&manager, "lab.test", |row| {
                row.serial = row.first.wrapping_add(1 << 31);
            }),
            "lost" | "seed" => {
                let mut witness = manager.witness_lock();
                let held = witness.as_mut().unwrap();
                held.rows.remove(&wire("lab.test"));
                match case {
                    "lost" => held.lost = true,
                    _ => held.seed_owed = true,
                }
            }
            _ => {}
        }
        if case == "past" {
            // A row past the bound reads apart from the good rows, as the start reads it.
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let rows = held.store.read_all().unwrap();
            held.rows = rows
                .rows
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect();
            held.past_bound = rows
                .past_bound
                .into_iter()
                .map(|row| (row.apex.clone(), row))
                .collect();
        }
        let bounds = match case {
            "fits" => (u64::MAX, u64::MAX),
            _ => (u64::MAX, 1),
        };
        rollback_bounds(bounds, || {
            generation(&manager, "back", Payload::Rollback { to: at_one }, NOW + 20);
        });
        let stop = stop_in(&live, "lab-test").unwrap();
        let starts = match case {
            "fits" => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, 4);
                continue;
            }
            "unwritten" => "witness: the rollback cannot write serial 4",
            "fenced" => "witness-fenced: ",
            "past" => "witness-bound: ",
            "lost" => "witness-history-lost: ",
            _ => "witness: the start writes the row of lab.test",
        };
        assert!(
            stop.as_deref().is_some_and(|stop| stop.starts_with(starts)),
            "{case}: {stop:?}"
        );
    }
}

/// With no witness held, as the command line with the server stopped, a rollback of a deleted zone
/// keeps the serial put back, as phase 09 does, and the next start judges it before it serves: it
/// waits for its move, and its move serves past the row (Q5). The control is the first test of
/// this file, where the process holds the witness and the rollback moves the text.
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
        generation(manager, "back", Payload::Rollback { to: at_one }, NOW + 30);
    });
    assert!(root_records(&dir).contains("(1 3600"));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert!(lab_stop(&live).starts_with("witness: "));
    manager.run_serial_moves(NOW + 150);
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 4);
    drop(manager);
}

/// A zone whose row stops it keeps that stop through a rollback, and its text still moves past
/// the serials that it served, 3, as with no witness: the running revision holds 4 (WR-A01). So
/// the way out of the stop of its row, here a row that serves again at 3 as `accept` or `raise`
/// writes it, and a restart, serve 4 and never 1. A zone beside it that its row does not stop
/// moves to 4 in the same rollback. The control is the rollback of the same zone with no stop of
/// its row, which serves 4 at once.
#[test]
fn a_zone_that_its_row_stops_keeps_the_stop_and_its_text_moves_past_what_it_served() {
    for case in ["served", "fenced", "past", "lost"] {
        let (dir, manager, live) = running(1);
        add_zone(&manager, "oth", 1, NOW + 1);
        let before = running_revision(&manager);
        generation(
            &manager,
            "three",
            Payload::Batch(vec![
                replaced(records_at("lab.test", 3, 9)),
                Payload::ReplaceFile {
                    path: path_of("oth-test", "records.zone"),
                    content: records_at("oth.test", 3, 9),
                },
            ]),
            NOW + 10,
        );
        let served_row = row(&manager_rows(&manager), "lab.test").unwrap().clone();
        {
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            let lab = wire("lab.test");
            match case {
                "fenced" => {
                    let fenced = WitnessRow {
                        state: WitnessState::Fenced,
                        ..served_row.clone()
                    };
                    held.store.write_row_as_is(&fenced).unwrap();
                    held.rows.insert(lab, fenced);
                }
                "past" => {
                    let past = WitnessRow {
                        serial: served_row.first.wrapping_add(1 << 31),
                        ..served_row.clone()
                    };
                    held.store.write_row_as_is(&past).unwrap();
                    let rows = held.store.read_all().unwrap();
                    held.rows = rows
                        .rows
                        .into_iter()
                        .map(|row| (row.apex.clone(), row))
                        .collect();
                    held.past_bound = rows
                        .past_bound
                        .into_iter()
                        .map(|row| (row.apex.clone(), row))
                        .collect();
                }
                "lost" => {
                    held.rows.remove(&lab);
                    held.lost = true;
                }
                _ => {}
            }
        }
        generation(&manager, "back", Payload::Rollback { to: before }, NOW + 20);
        assert_eq!(served(&live, "oth-test").0, 4, "{case}");
        assert_eq!(stop_in(&live, "oth-test"), Some(None), "{case}");
        assert!(
            root_records(&dir).contains("(4 3600"),
            "{case}: the running revision holds 4"
        );
        let stop = stop_in(&live, "lab-test").unwrap();
        let starts = match case {
            "served" => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, 4);
                continue;
            }
            "fenced" => "witness-fenced: ",
            "past" => "witness-bound: ",
            _ => "witness-history-lost: ",
        };
        assert!(
            stop.as_deref().is_some_and(|stop| stop.starts_with(starts)),
            "{case}: {stop:?}"
        );
        // The way out: the row of the apex serves again at 3.
        manager
            .witness_lock()
            .as_ref()
            .unwrap()
            .store
            .write_row_as_is(&served_row)
            .unwrap();
        drop((manager, live));
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "lab-test"), Some(None), "{case}");
        assert_eq!(served(&live, "lab-test").0, 4, "{case}");
        assert_eq!(manager.run_serial_moves(NOW + 150), [], "{case}");
        drop(manager);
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

/// A zone that a rollback stops while a wait of the witness holds it gets the stop of the
/// rollback, which lasts until the process ends: the wait no longer hides it (WR-A04). Once the
/// wait is gone, a later generation still holds the zone stopped. The control: the same rollback
/// with no wait stops the zone the same way.
#[test]
fn a_stop_of_a_rollback_comes_before_a_wait_of_its_zone() {
    for waits in [true, false] {
        let (_dir, manager, live) = running(1);
        let at_one = running_revision(&manager);
        generation(
            &manager,
            "three",
            replaced(records_at("lab.test", 3, 9)),
            NOW + 10,
        );
        if waits {
            let zones = std::sync::Arc::clone(&live.load().zones);
            let mut witness = manager.witness_lock();
            witness.as_mut().unwrap().waits.insert(
                super::waits::lab(),
                super::super::gate::Wait {
                    kind: super::super::gate::WaitKind::Failed,
                    reason: std::sync::Arc::from("witness: a test holds the zone"),
                    zones,
                    head: None,
                    revision: running_revision(&manager),
                    replayed: None,
                },
            );
        }
        rollback_bounds((u64::MAX, 1), || {
            generation(&manager, "back", Payload::Rollback { to: at_one }, NOW + 20);
        });
        let expected = "witness: the rollback cannot write serial 4";
        assert!(lab_stop(&live).starts_with(expected), "{waits}");
        manager
            .witness_lock()
            .as_mut()
            .unwrap()
            .waits
            .remove(&super::waits::lab());
        generation(
            &manager,
            "note",
            Payload::CreateFile {
                path: std::path::PathBuf::from("notes/a.md"),
                content: String::from("a note\n"),
            },
            NOW + 30,
        );
        assert!(lab_stop(&live).starts_with(expected), "{waits}");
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
        let (files, serials) = manager.rollback_serials(
            manager.files_of(at_one).unwrap(),
            manager.generations.current().unwrap(),
            NOW + 20,
        );
        assert!(serials.stops.is_empty(), "{:?}", serials.stops);
        let text =
            String::from_utf8(files[&path_of("example-test", "records.zone")].0.clone()).unwrap();
        assert!(
            text.contains(&format!("( {moved} 3600")),
            "{updated}: {text}"
        );
    }
}
