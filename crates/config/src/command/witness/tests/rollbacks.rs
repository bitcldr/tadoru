//! The rollback against the serial witness.

use super::generation::{manager_rows, records_at, replaced, running};
use super::thaws::raise_row;
use super::*;
use dns_proto::Serial;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The running revision of `manager`.
fn current(manager: &ConfigManager) -> u64 {
    (manager.generations.current().unwrap().unwrap()).value()
}

/// The `records.zone` of zone `id` in the running revision of `manager`.
fn running_text(manager: &ConfigManager, id: &str) -> String {
    let files = manager.files_of(Revision::new(current(manager))).unwrap();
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
/// process that holds no witness, as a command of the command line with the server stopped, keeps
/// 40, as a rollback did before the witness.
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
        Payload::Rollback {
            to: Revision::new(at_forty),
        },
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 42);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| (row.first, row.serial)),
        Some((Serial::new(40), Serial::new(42)))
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
        Payload::Rollback {
            to: Revision::new(at_forty),
        },
        NOW + 30,
    );
    assert!(running_text(&manager, "lab-test").contains("(40 3600"));
}

/// A rollback that puts back an apex that the zone no longer serves counts from the row of that
/// apex. `lab-test` served `lab.test` at 40 and 41, then moved to `other.test` and served 9000
/// there. The rollback to its revision at 40 serves `lab.test` at 42: the serials of `other.test`
/// are of another apex. The control: a process that holds no witness keeps 40 and warns, as a
/// rollback did before the witness.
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
        Payload::Rollback {
            to: Revision::new(at_forty),
        },
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 42);
    assert_eq!(
        row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
        Some(Serial::new(42))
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
        Payload::Rollback {
            to: Revision::new(at_forty),
        },
        NOW + 30,
    );
    assert!(running_text(&manager, "lab-test").contains("(40 3600"));
}

/// A rollback counts past every zone that serves its apex now, whatever its id. Zone `a-test`
/// served `example.test` at 40 and 41, and moved to `away.test`. Zone `example-test` then served
/// `example.test` at 42 and took an update to 43, which the row holds as well. The rollback to the
/// revision where `a-test` served 41 removes `example-test`, and `a-test` serves 44: past the 43
/// that the apex served under another id. The control: with no update, the apex served 42, and
/// `a-test` serves 43.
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
                .zones()
                .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 50))
                .unwrap();
            assert_eq!(served(&live, "example-test").0, 43);
        }
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(at_forty_one),
            },
            NOW + 60,
        );
        assert_eq!(stop_in(&live, "example-test"), None);
        assert_eq!(stop_in(&live, "a-test"), Some(None));
        let expected = if updated { 44 } else { 43 };
        assert_eq!(served(&live, "a-test").0, expected, "updated: {updated}");
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(Serial::new(expected))
        );
    }
}

/// A rollback after a delete of a zone that kept its journal counts from the row alone, not from
/// that journal, and the row holds the serial of each update. The journal names the id of the zone
/// and not which zone of that id wrote it, so it does not tell which apex its serials belong to.
/// `example.test` takes an update to 2, which the update writes into its row. The zone is deleted,
/// its journal stays, and the rollback to its revision at 1 moves the zone past the row to 3, with
/// no `SerialMove`. The control: with no update, the row holds 1, and the rollback serves 1, the
/// content that the apex served at 1.
#[test]
fn a_rollback_of_a_zone_with_a_kept_journal_counts_from_its_row_alone() {
    for updated in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let with_zone = current(&manager);
        if updated {
            manager
                .zones()
                .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 10))
                .unwrap();
            assert_eq!(
                row(&manager_rows(&manager), "example.test").map(|row| row.serial),
                Some(Serial::new(2))
            );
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
        assert_eq!(
            state_root(&dir)
                .join("zones/example-test")
                .join(zone_store::journal::FILE)
                .exists(),
            updated
        );
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(with_zone),
            },
            NOW + 30,
        );
        let expected = if updated { 3 } else { 1 };
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        assert_eq!(
            served(&live, "example-test").0,
            expected,
            "updated: {updated}"
        );
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(Serial::new(expected))
        );
        assert!(
            running_text(&manager, "example-test").contains(&format!("( {expected} 3600")),
            "{}",
            running_text(&manager, "example-test")
        );
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 40)),
            []
        );
    }
}

/// `lab-test` turned off at serial `serial`: a zone that serves nothing and holds that serial, in
/// the live snapshot and in the files of the running revision, which a rollback counts.
fn lab_off_at(manager: &ConfigManager, serial: u32, now: i64) {
    generation(
        manager,
        &format!("off-{serial}"),
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/lab-test/zone.toml"),
                content: String::from("name = \"lab.test\"\nkind = \"primary\"\nenabled = false\n"),
            },
            replaced(records_at("lab.test", serial, 8)),
        ]),
        now,
    );
}

/// What a dry run of a rollback to `to` would publish of `lab-test`: its stop, through the next
/// set, the judgment and the gate of the generation.
fn dry_stop(manager: &ConfigManager, to: u64, now: i64) -> Option<String> {
    let current = manager.generations.current().unwrap();
    let rollback = crate::command::tests::command(
        "dry-back",
        Payload::Rollback {
            to: Revision::new(to),
        },
    );
    let mut next =
        manager.locked_for_tests(|locked| locked.next_set(&rollback, current, now, None).unwrap());
    let revision = manager.control.next_revision().unwrap();
    let judged = manager.locked_for_tests(|locked| {
        locked
            .judge(
                &rollback,
                revision,
                current,
                &mut next,
                now,
                crate::command::Run::Dry,
            )
            .unwrap()
    });
    judged
        .snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "lab-test")
        .and_then(|zone| zone.stopped().map(str::to_owned))
}

/// A rollback stops its zone where no serial is ahead of every serial that the apex served or
/// holds now. `lab.test` served 1000, then `lab-test` was turned off at
/// 1000 + 2^31, which RFC 1982 does not order with the row. The rollback to the revision at 1000
/// lands, its dry run and its publish stop the zone with the reason, which names the restart, and
/// no row is written. The control: turned off at 990, behind the row, the rollback serves 1000,
/// which the row names with the same records.
#[test]
fn a_rollback_with_no_serial_ahead_of_the_others_stops_its_zone() {
    for undefined in [true, false] {
        let (_dir, manager, live) = running(1000);
        let at_thousand = current(&manager);
        let off = if undefined { 1000 + (1 << 31) } else { 990 };
        lab_off_at(&manager, off, NOW + 10);
        let dry = dry_stop(&manager, at_thousand, NOW + 20);
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(at_thousand),
            },
            NOW + 20,
        );
        let stop = stop_in(&live, "lab-test").unwrap();
        assert_eq!(dry, stop, "undefined: {undefined}");
        assert_eq!(
            row(&manager_rows(&manager), "lab.test").map(|row| row.serial),
            Some(Serial::new(1000))
        );
        match undefined {
            true => {
                let reason = stop.unwrap();
                assert!(
                    reason.starts_with(
                        "witness: the rollback puts zone lab-test back at serial 1000"
                    ) && reason.contains("no serial is ahead of every serial that lab.test")
                        && reason.contains("A restart lifts the stop"),
                    "{reason}"
                );
            }
            false => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, 1000);
            }
        }
    }
}

/// A rollback stops its zone where the serial after the highest one that the apex holds is not
/// ahead of each, and where the text cannot take the serial. `lab.test` served 1000, then
/// `lab-test` was turned off at 1000 + 2^31 - 1: its next serial is 2^31 from the row. The
/// control: turned off at 1000 + 2^31 - 3, the rollback moves to 1000 + 2^31 - 2, inside the
/// bound, and serves. The same control with the bound of the set lowered stops the zone, and the
/// reason names the bound and the restart.
#[test]
fn a_rollback_whose_next_serial_is_not_ahead_of_each_stops_its_zone() {
    for (off, lowered) in [
        (1000 + (1 << 31) - 1, false),
        (1000 + (1 << 31) - 3, false),
        (1000 + (1 << 31) - 3, true),
    ] {
        let (_dir, manager, live) = running(1000);
        let at_thousand = current(&manager);
        lab_off_at(&manager, off, NOW + 10);
        if lowered {
            crate::command::rollback::LOWERED.with(|bounds| bounds.set(Some((u64::MAX, 1))));
        }
        let dry = dry_stop(&manager, at_thousand, NOW + 20);
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(at_thousand),
            },
            NOW + 20,
        );
        crate::command::rollback::LOWERED.with(|bounds| bounds.set(None));
        let stop = stop_in(&live, "lab-test").unwrap();
        assert_eq!(dry, stop, "{off} {lowered}");
        match (off == 1000 + (1 << 31) - 1, lowered) {
            (true, _) => {
                let reason = stop.unwrap();
                assert!(
                    reason.contains("no serial is ahead of every serial that lab.test"),
                    "{reason}"
                );
            }
            (false, true) => {
                let reason = stop.unwrap();
                assert!(
                    reason.contains("octets in total")
                        && reason.contains("serial 2147484646")
                        && reason.contains("A restart lifts the stop"),
                    "{reason}"
                );
            }
            (false, false) => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, 2_147_484_646);
            }
        }
    }
}

/// A stronger stop wins over the stop of a rollback: a fenced row, a move that has no room inside
/// the bound, and a frozen journal too far behind the row. Each case is a rollback that would stop
/// for no serial ahead of the others, and each zone shows the stop with the way out of its own
/// cause.
#[test]
fn a_stronger_stop_wins_over_the_stop_of_a_rollback() {
    // A fenced row.
    let (_dir, manager, live) = running(1000);
    let at_thousand = current(&manager);
    lab_off_at(&manager, 1000 + (1 << 31), NOW + 10);
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let mut row = held.rows.get(&wire("lab.test")).unwrap().clone();
        row.state = WitnessState::Fenced;
        held.store
            .record(&[state::WitnessWrite::Import(row.clone())])
            .unwrap();
        held.rows.insert(row.apex.clone(), row);
    }
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(at_thousand),
        },
        NOW + 20,
    );
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(stop.starts_with("witness-fenced"), "{stop}");

    // No room inside the bound: the row at the last serial inside it, and the zone turned off at
    // 2^31 from the row.
    let (_dir, manager, live) = running(1000);
    let at_thousand = current(&manager);
    let last = 1000 + (1 << 31) - 1;
    raise_row(&manager, "lab.test", last);
    lab_off_at(&manager, 999, NOW + 10);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(at_thousand),
        },
        NOW + 20,
    );
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(stop.starts_with("witness-bound"), "{stop}");

    // A frozen journal: `new-test` is deleted, and its journal ends in a freeze at 5, while
    // `new.test` served 5 + 2^31 - 1, and `off-test`, turned off, holds 4 at the same apex.
    let (dir, manager, live) = running(1);
    generation(
        &manager,
        "new",
        super::generation::zone_files("new-test", "new.test", 5, 9),
        NOW + 10,
    );
    let made = current(&manager);
    let gone = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/new-test/{name}")),
    };
    let off = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/off-test/{name}")),
        content,
    };
    generation(
        &manager,
        "swap",
        Payload::Batch(vec![
            gone("zone.toml"),
            gone("records.zone"),
            off(
                "zone.toml",
                String::from("name = \"new.test\"\nkind = \"primary\"\nenabled = false\n"),
            ),
            off("records.zone", records_at("new.test", 4, 9)),
        ]),
        NOW + 20,
    );
    super::generation::kept_frozen_journal(&dir, "new-test", 5);
    raise_row(&manager, "new.test", 5 + (1 << 31) - 1);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
        NOW + 30,
    );
    let stop = stop_in(&live, "new-test").unwrap().unwrap();
    assert!(stop.contains("frozen at serial 5"), "{stop}");
}

/// A rollback that cannot choose a serial leaves a wait for a thaw as it is: the way out of a
/// frozen zone behind its row is the thaw, which a restart does not change. `new.test` holds a row
/// at 1000 + 2^31, and `new-test`, made and frozen at 1000 by a command with the server stopped,
/// waits frozen at the start. A rollback that keeps its files has no serial ahead of the others for
/// it, and the zone keeps the reason of its wait. The control: the same zone not frozen waits for
/// its move, and the rollback stops it with its own reason. The row lies where no command of this
/// build puts it, since no other state gives a frozen zone no order.
#[test]
fn a_rollback_stop_leaves_a_wait_for_a_thaw_as_it_is() {
    const FAR: u32 = 1000 + (1 << 31);
    for frozen in [true, false] {
        let (dir, manager, _live) = serving();
        generation(
            &manager,
            "new",
            super::generation::zone_files("new-test", "new.test", 1000, 9),
            NOW,
        );
        let before = current(&manager);
        add_zone(&manager, "lab", 1, NOW + 5);
        if frozen {
            manager
                .zones()
                .freeze(
                    &zone::ZoneId::new("new-test").unwrap(),
                    crate::command::tests::id("freeze-new"),
                    (
                        crate::command::tests::by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(NOW + 10),
                )
                .unwrap();
        }
        drop(manager);
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        store
            .record(&[state::WitnessWrite::Serve(WitnessRow {
                spent_at: None,
                apex: wire("new.test"),
                first: Serial::new(FAR),
                serial: Serial::new(FAR),
                digest: Some([7; 32]),
                digest_version: zone::ContentDigest::VERSION,
                state: WitnessState::Served,
                zone_id: None,
                served_at: UnixSeconds::new(NOW),
                max_expire: Some(604_800),
            })])
            .unwrap();
        drop(store);
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let id = zone::ZoneId::new("new-test").unwrap();
        assert!(manager.witness_wait_of(&id).is_some());
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(before),
            },
            NOW + 110,
        );
        let stop = stop_in(&live, "new-test").unwrap().unwrap();
        match frozen {
            true => assert!(
                stop.contains("tadoru zone thaw new-test --serial-bump")
                    && !stop.contains("the rollback puts"),
                "{stop}"
            ),
            false => assert!(
                stop.contains("the rollback puts zone new-test back"),
                "{stop}"
            ),
        }
    }
}

/// A rollback counts past the update of a zone that was deleted since, whatever its id, because the
/// update wrote its serial into the row of the apex. Zone `a-test` serves `example.test` at 40. A
/// generation deletes it, and makes `example-test` there at 41, which takes an update to 42. A
/// generation deletes `example-test`. The rollback to the revision of `a-test` puts it back, and it
/// serves 43, past the 42 that the apex served, with no `SerialMove`. The control: with no update,
/// the apex served 41, and `a-test` serves 42. Before an update wrote its serial into the row, it
/// served 42 there too, with other records.
#[test]
fn a_rollback_counts_past_the_update_of_a_zone_deleted_since() {
    for updated in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        let file = |id: &str, name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
            content,
        };
        let gone = |id: &str, name: &str| Payload::DeleteFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{name}")),
        };
        generation(
            &manager,
            "a-at-x",
            Payload::Batch(vec![
                gone("example-test", "zone.toml"),
                gone("example-test", "records.zone"),
                file(
                    "a-test",
                    "zone.toml",
                    String::from("name = \"example.test\"\nkind = \"primary\"\n"),
                ),
                file("a-test", "records.zone", records_at("example.test", 40, 8)),
            ]),
            NOW + 10,
        );
        let with_a = current(&manager);
        generation(
            &manager,
            "b-at-x",
            Payload::Batch(vec![
                gone("a-test", "zone.toml"),
                gone("a-test", "records.zone"),
                file(
                    "example-test",
                    "zone.toml",
                    crate::command::tests::ZONE_META.to_owned(),
                ),
                file(
                    "example-test",
                    "records.zone",
                    records_at("example.test", 41, 8),
                ),
            ]),
            NOW + 20,
        );
        assert_eq!(served(&live, "example-test").0, 41);
        if updated {
            manager
                .zones()
                .submit_update(command("u1", add("a", 1)), UnixSeconds::new(NOW + 30))
                .unwrap();
            assert_eq!(served(&live, "example-test").0, 42);
        }
        generation(
            &manager,
            "b-gone",
            Payload::Batch(vec![
                gone("example-test", "zone.toml"),
                gone("example-test", "records.zone"),
            ]),
            NOW + 40,
        );
        generation(
            &manager,
            "back",
            Payload::Rollback {
                to: Revision::new(with_a),
            },
            NOW + 50,
        );
        let expected = if updated { 43 } else { 42 };
        assert_eq!(stop_in(&live, "a-test"), Some(None));
        assert_eq!(served(&live, "a-test").0, expected, "updated: {updated}");
        assert_eq!(
            row(&manager_rows(&manager), "example.test").map(|row| row.serial),
            Some(Serial::new(expected))
        );
        assert!(
            running_text(&manager, "a-test").contains(&format!("({expected} 3600")),
            "{}",
            running_text(&manager, "a-test")
        );
        assert_eq!(
            manager
                .witness()
                .run_serial_moves(UnixSeconds::new(NOW + 60)),
            []
        );
    }
}

/// A rollback to a primary at 3000000000, while a secondary with no copy serves its apex, keeps
/// 3000000000: the stand-in SOA of the secondary is no serial that a secondary of the apex holds.
/// Break: the serials at the apex read from the SOA of each zone, which takes the stand-in 0,
/// ahead of 3000000000, and moves the serial past it.
#[test]
fn a_rollback_counts_no_serial_of_a_zone_with_no_copy() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live) = super::moves::started_taking(&dir, NOW);
    add_zone(&manager, "lab", 3_000_000_000, NOW + 10);
    let at = current(&manager);
    let secondary = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: String::from(
            "name = \"lab.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        ),
    };
    generation(
        &manager,
        "secondary",
        Payload::Batch(match delete_lab() {
            Payload::Batch(mut gone) => {
                gone.push(secondary);
                gone
            }
            other => vec![other, secondary],
        }),
        NOW + 20,
    );
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(at),
        },
        NOW + 30,
    );
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    assert_eq!(served(&live, "lab-test").0, 3_000_000_000);
}

/// A rollback to a revision where the zone is a secondary with no copy, beside the row of a primary
/// that served its apex, keeps it stopped `unloaded` and writes it no `records.zone`: a zone with
/// no copy holds no serial to put back, so the rollback gives it no note and no stop. Break: the
/// skip of a target with no SOA of its own taken out of the rollback, which then judges its
/// stand-in against the row and notes a serial that it cannot write.
#[test]
fn a_rollback_to_a_secondary_puts_back_no_serial() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, live) = super::moves::started_taking(&dir, NOW);
    add_zone(&manager, "lab", 40, NOW + 10);
    let secondary = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: String::from(
            "name = \"lab.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        ),
    };
    generation(
        &manager,
        "secondary",
        Payload::Batch(match delete_lab() {
            Payload::Batch(mut gone) => {
                gone.push(secondary);
                gone
            }
            other => vec![other, secondary],
        }),
        NOW + 20,
    );
    let at = current(&manager);
    generation(
        &manager,
        "gone",
        Payload::DeleteFile {
            path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        },
        NOW + 30,
    );
    // The rollback gives the zone no serial to write and no stop, as its notes say.
    let (_, notes, stops) = manager.rollback_serials(
        manager.files_of(Revision::new(at)).unwrap(),
        manager.generations.current().unwrap().map(Revision::value),
        NOW + 40,
    );
    assert!(notes.is_empty() && stops.is_empty(), "{notes:?} {stops:?}");
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(at),
        },
        NOW + 40,
    );
    assert_eq!(
        stop_in(&live, "copy-test"),
        Some(Some(String::from(zone::Zone::UNLOADED)))
    );
    let files = manager.files_of(Revision::new(current(&manager))).unwrap();
    assert!(!files.contains_key(std::path::Path::new("zones/copy-test/records.zone")));
    assert!(files.contains_key(std::path::Path::new("zones/copy-test/zone.toml")));
}
