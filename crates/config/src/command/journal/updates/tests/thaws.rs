//! The thaw of a frozen zone through the applier, and what a start makes of a thaw.

use super::*;

/// A thaw whose files raise the room of the set past the whole is refused, and the zone stays
/// frozen.
#[test]
fn a_thaw_past_the_room_of_the_set_is_refused() {
    let (dir, manager, live, frozen) = frozen_serving();
    manager.set_room_for_tests(u64::MAX, running_room(&manager, &live) + 100);
    let comment = format!("; {}\n", "c".repeat(4000));
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), &comment),
    )
    .unwrap();
    let refused = manager.zones().thaw(
        &example_test(),
        id("thaw-1"),
        (
            operator(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(400),
        crate::ThawSerial::AsWritten,
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the thaw is refused: {refused:?}");
    };
    assert!(
        error
            .to_string()
            .contains("once each zone with updates is checkpointed"),
        "{error}"
    );
    assert!(example_served(&live).frozen().is_some(), "still frozen");
}

/// A frozen zone with updates is not noted due, and the refusal says that its room waits for
/// its thaw.
#[test]
fn a_refusal_says_that_the_room_of_a_frozen_zone_waits_for_its_thaw() {
    let (_dir, manager, live, _frozen) = frozen_serving();
    manager.set_room_for_tests(u64::MAX, running_room(&manager, &live) + 100);
    let refused = manager.submit(
        crate::command::tests::command("big", sized_note("big", 1000)),
        UnixSeconds::new(400),
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    let error = error.to_string();
    assert!(
        error.contains("frozen") && error.contains("example-test"),
        "{error}"
    );
    assert!(!error.contains("noted due"), "{error}");
    assert!(!due(&manager), "the frozen zone is not due");
}

/// A thaw reads the journal of its frozen zone before it appends. Where that reading finds the
/// journal unlike what this process wrote, the thaw is refused with true words, and it stops
/// the zone. Review found no test of the thaw.
#[test]
fn a_thaw_of_a_zone_whose_journal_differs_stops_it() {
    let (_dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager.zones().freeze(
            &example_test(),
            tadoru_core::CommandId::new("f1").unwrap(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(210),
        ),
        Ok(crate::command::zone_files::freeze::Freeze::Made(_))
    ));
    with_another_history(&manager);
    let refused = manager
        .zones()
        .thaw(
            &example_test(),
            tadoru_core::CommandId::new("t1").unwrap(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
            crate::command::zone_files::thaw::ThawSerial::AsWritten,
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains(&differs_words(2)), "{refused}");
    assert!(!refused.contains("next start"), "{refused}");
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// The marks of a generation that thaws the frozen zone of [`frozen_start`], with its thaw at
/// `time`, and the thaw. The journal ends in the freeze, so it does not hold the thaw yet.
#[cfg(debug_assertions)]
fn thawing(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
    time: u64,
) -> (crate::generation::Marks, crate::generation::ThawRecord) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let (freeze, _) = reading.transactions.last().unwrap();
    let thaw = crate::generation::ThawRecord {
        zone: "example-test".into(),
        sequence: freeze.sequence + 1,
        serial_before: freeze.serial_after,
        serial_after: freeze.serial_after.plus(1),
        time,
        command: [7; 16],
        bumped_from: None,
    };
    let mark = thaw.mark(reading.header.id.octets()).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let mut marks = marks_of(manager, revision.value());
    marks.unmarked.retain(|zone| zone != "example-test");
    marks.zones.retain(|marks| marks.zone != "example-test");
    marks.zones.push(crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark,
        head: mark,
    });
    marks.thaws.push(thaw.clone());
    (marks, thaw)
}

/// The journal of `example-test` read for `marks`, as `reader` reads it.
#[cfg(debug_assertions)]
fn read_for(
    manager: &ConfigManager,
    marks: &crate::generation::Marks,
    reader: ReadFor,
) -> Result<OneReplay, Stop> {
    let revision = manager.generations.current().unwrap().unwrap();
    let snapshot = crate::command::tests::served_of(manager, revision.value());
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let zones = manager.roots.state.path.join(crate::ZONES_DIR);
    manager.replay_one(
        &zones,
        &served,
        ZoneRecord::in_marks(marks, &example_test()),
        revision.value(),
        reader,
    )
}

/// A thaw that a generation commits and the journal does not hold yet reads, for the check of
/// that generation, as the zone thawed at its files, with nothing replayed. The start appends
/// the thaw before it reads, so a start that still finds it missing stops the zone and says
/// why.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_does_not_hold_yet_reads_thawed() {
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (marks, _thaw) = thawing(&dir, &manager, 1_791_400_000);
    let one = read_for(&manager, &marks, ReadFor::Generation).expect("read thawed");
    assert!(one.frozen.is_none(), "thawed");
    assert!(one.replayed.is_none() && one.at_files.is_none() && one.count == 0);
    let Err(Stop::Journal(reason)) = read_for(&manager, &marks, ReadFor::Start) else {
        panic!("the start stops the zone");
    };
    assert!(reason.contains("the thaw of its generation"), "{reason}");

    // The check of the generation serves it thawed, and keeps no freeze of it.
    let revision = manager.generations.current().unwrap().unwrap();
    let (snapshot, out) = manager.locked_for_tests(|locked| {
        locked
            .replay_for_generation(
                manager.snapshot_of(revision).unwrap(),
                &marks,
                &|_| true,
                crate::command::Run::Save,
            )
            .unwrap()
    });
    assert!(out.frozen.is_empty() && out.stopped.is_empty());
    let served = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap();
    assert!(served.frozen().is_none() && served.stopped().is_none());
}

/// A thaw that the journal holds reads by the marks, thawed, for the check and the start alike.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_holds_reads_by_its_marks() {
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
    append_marks(&dir, &manager, &[thaw.transaction()]);
    for reader in [ReadFor::Generation, ReadFor::Start] {
        let one = read_for(&manager, &marks, reader).expect("read thawed");
        assert!(one.frozen.is_none() && one.count == 0);
    }
}

/// A thaw that the journal does not hold is read thawed only where everything says it is the
/// next transaction of the journal. Otherwise the zone stops, as for any mark that the journal
/// does not hold, or a journal that lost it: a mark of another thaw, a thaw from another serial or past the next
/// sequence, a journal whose last transaction is no freeze, and a journal that the ledger
/// knows to go further.
#[cfg(debug_assertions)]
#[test]
fn a_thaw_that_its_journal_does_not_match_stops_the_zone() {
    let stops = |manager: &ConfigManager, marks: &crate::generation::Marks, case: &str| {
        let reading = read_for(manager, marks, ReadFor::Generation);
        assert!(
            matches!(&reading, Err(Stop::Journal(_))),
            "{case}: {:?}",
            reading.as_ref().err()
        );
    };
    let (dir, manager, _live, _replayed, _serial) = frozen_start();
    let (mut marks, _) = thawing(&dir, &manager, 1_791_400_000);
    marks.thaws[0].time += 1;
    stops(&manager, &marks, "another time than its mark");

    let (mut marks, thaw) = thawing(&dir, &manager, 1_791_400_000);
    let mark = |thaw: &crate::generation::ThawRecord| {
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        thaw.mark(reading.header.id.octets()).unwrap()
    };
    let set = |marks: &mut crate::generation::Marks, thaw: crate::generation::ThawRecord| {
        let at = mark(&thaw);
        marks.zones.last_mut().unwrap().base = at;
        marks.zones.last_mut().unwrap().head = at;
        marks.thaws[0] = thaw;
    };
    set(
        &mut marks,
        crate::generation::ThawRecord {
            serial_before: thaw.serial_before.plus(1),
            ..thaw.clone()
        },
    );
    stops(&manager, &marks, "another serial");
    set(
        &mut marks,
        crate::generation::ThawRecord {
            sequence: thaw.sequence + 1,
            ..thaw.clone()
        },
    );
    stops(&manager, &marks, "past the next sequence");

    // The ledger knows the journal past its freeze.
    let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    manager
        .control
        .record_highest(state::JournalPlace {
            journal: reading.header.id.octets(),
            sequence: thaw.sequence,
        })
        .unwrap();
    stops(&manager, &marks, "the ledger knows more");

    // A journal whose last transaction is a change, not the freeze.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let (marks, _) = thawing(&dir, &manager, 1_791_400_000);
    stops(&manager, &marks, "no freeze");
}

/// A thaw whose `zones` in the config root is a link to a tree outside it names nothing of that
/// tree: the look at the directory of the zone and the list of the zones it can have moved to
/// go through held directories, and the link refuses both. The look and the list by path read
/// the tree outside, and the refusal named its zone.
#[test]
fn a_thaw_names_no_zone_of_a_tree_behind_a_link() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    let zones = dir.path().join("config/zones");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(outside.join("outside-test")).unwrap();
    std::fs::write(
        outside.join("outside-test/zone.toml"),
        "name = \"outside.test\"\n",
    )
    .unwrap();
    std::fs::rename(&zones, dir.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&outside, &zones).unwrap();
    let error = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .map(|_| ())
        .expect_err("a thaw through a link")
        .to_string();
    assert!(!error.contains("outside-test"), "{error}");
    assert!(error.contains("symbolic link"), "{error}");
}

/// The applier holds a thaw to its journal and its files whoever sends it, before it stages
/// anything: a thaw of another sequence or from another serial than the freeze, a file at
/// another serial than the thaw, and a changed record at the serial of the freeze are refused.
/// The right thaw makes a generation that commits it, marks it as base and head, and serves the
/// zone thawed.
#[test]
fn the_applier_holds_a_thaw_to_its_journal_and_its_files() {
    let (_dir, manager, live, frozen) = frozen_serving();
    let next = frozen.serial.plus(1);
    let edit = || records_at(next.value(), "new IN A 192.0.2.9\n");
    let wrong = [
        (
            crate::generation::ThawRecord {
                sequence: frozen.sequence + 2,
                ..thaw_of(frozen, next.value())
            },
            edit(),
            "does not end in the freeze",
        ),
        (
            crate::generation::ThawRecord {
                serial_before: frozen.serial.plus(7),
                ..thaw_of(frozen, next.value())
            },
            edit(),
            "does not end in the freeze",
        ),
        (
            thaw_of(frozen, next.plus(1).value()),
            edit(),
            "another serial",
        ),
        (
            thaw_of(frozen, frozen.serial.value()),
            records_at(frozen.serial.value(), "new IN A 192.0.2.9\n"),
            "the serial did not move",
        ),
    ];
    let revision = manager.generations.current().unwrap();
    for (number, (thaw, records, says)) in wrong.into_iter().enumerate() {
        let error = manager
            .submit(
                thaw_command(&format!("thaw-{number}"), records, thaw),
                UnixSeconds::new(400),
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }

    let applied = manager
        .submit(
            thaw_command("thaw-right", edit(), thaw_of(frozen, next.value())),
            UnixSeconds::new(410),
        )
        .unwrap();
    assert!(holds_new(&live), "the edit serves");
    assert_eq!(example_served(&live).frozen(), None);
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws, [thaw_of(frozen, next.value())]);
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.head, marks.base);
    assert_eq!(marks.base.sequence, frozen.sequence + 1);
    assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
}

/// After the flip of its generation and before the publish, the applier appends the thaw to
/// the journal: the zone is thawed, its files take changes, it takes an update, and a start
/// reads it thawed.
#[test]
fn a_thaw_is_appended_after_its_flip() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let next = frozen.serial.plus(1);
    manager
        .submit(
            thaw_command(
                "thaw-right",
                records_at(next.value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, next.value()),
            ),
            UnixSeconds::new(410),
        )
        .unwrap();
    assert_eq!(
        *journal_of(&dir).last().unwrap(),
        thaw_of(frozen, next.value()).transaction()
    );
    assert_eq!(
        manager.files_held(&example_test()),
        crate::command::Held::Free
    );
    manager
        .zones()
        .submit_update(command("u-after", add("after", 7)), UnixSeconds::new(500))
        .expect("a thawed zone takes an update");
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.frozen.is_empty() && replayed.stopped.is_empty());
    assert!(holds_new(&live));
}

/// A record turned off, or turned on, is a change of the records, so a thaw that moves one at
/// the serial of the freeze is refused, and one at a serial ahead is taken, through the wrap
/// of RFC 1982 too.
#[test]
fn a_record_turned_off_is_a_change_for_the_serial() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live, frozen) = frozen_serving();
    // The records of the zone at the freeze: its files, with h0 from the update.
    assert!(
        example_served(&live)
            .holds()
            .any(|record| record.name.to_string().starts_with("h0."))
    );
    let at_freeze = records_at(frozen.serial.value(), "h0 IN A 192.0.2.1\n");
    let turned = |serial: u32| {
        at_freeze
            .replace(&format!("( {} ", frozen.serial), &format!("( {serial} "))
            .replace("h0 IN A 192.0.2.1\n", ";off h0 IN A 192.0.2.1\n")
    };
    let error = manager
        .submit(
            thaw_command(
                "thaw-equal",
                turned(frozen.serial.value()),
                thaw_of(frozen, frozen.serial.value()),
            ),
            UnixSeconds::new(400),
        )
        .expect_err("turned off at the serial of the freeze");
    assert!(
        error.to_string().contains("the serial did not move"),
        "{error}"
    );
    manager
        .submit(
            thaw_command(
                "thaw-ahead",
                turned(frozen.serial.plus(1).value()),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(410),
        )
        .expect("turned off at a serial ahead");
    assert!(
        example_served(&live)
            .turned_off()
            .iter()
            .any(|record| record.name.to_string().starts_with("h0.")),
        "served off"
    );

    // A freeze at the highest serial, and a thaw at 0, which RFC 1982 reads as ahead.
    let (_dir, manager, live) = serving();
    generation(
        &manager,
        "highest",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: records_at(u32::MAX, "x IN A 192.0.2.5\n"),
        },
        150,
    );
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-max"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(frozen.serial, u32::MAX);
    let turned = |serial: u32| records_at(serial, ";off x IN A 192.0.2.5\n");
    let error = manager
        .submit(
            thaw_command("thaw-max", turned(u32::MAX), thaw_of(frozen, u32::MAX)),
            UnixSeconds::new(300),
        )
        .expect_err("turned off at the highest serial again");
    assert!(
        error.to_string().contains("the serial did not move"),
        "{error}"
    );
    manager
        .submit(
            thaw_command("thaw-wrap", turned(0), thaw_of(frozen, 0)),
            UnixSeconds::new(310),
        )
        .expect("0 is ahead of the highest serial");
    assert_eq!(example_served(&live).frozen(), None);
}

/// The applier refuses a thaw of a zone that is stopped, whoever sends it, as the thaw command
/// does before its row.
#[test]
fn the_applier_refuses_a_thaw_of_a_stopped_zone() {
    let (_dir, manager, _live, frozen) = frozen_serving();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    let error = manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), ""),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(400),
        )
        .expect_err("a stopped zone");
    assert!(error.to_string().contains("is stopped"), "{error}");
}

/// Right before the append after the flip, the applier reads the journal again, and holds it to
/// the whole rule: a journal put in its place, with the same transactions and another id, takes
/// no thaw, and the zone is stopped for the start to finish.
#[test]
fn a_journal_put_in_place_before_the_append_takes_no_thaw() {
    let (dir, manager, live, frozen) = frozen_serving();
    crate::command::zone_files::thaw::REPLACE_BEFORE_THAW_APPEND.with(|replace| replace.set(true));
    manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(400),
        )
        .unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(reading.header.id.octets(), [0x55; 16]);
    assert_eq!(
        reading.transactions.last().unwrap().0.kind,
        zone::journal::Kind::Freeze,
        "no thaw in the journal put in place"
    );
    assert!(example_served(&live).stopped().is_some());
}

/// A thaw nested in a batch is refused: it commits a transaction of the journal, so it is a
/// command on its own.
#[test]
fn a_thaw_in_a_batch_is_refused() {
    let (_dir, manager, _live, frozen) = frozen_serving();
    let thaw = thaw_command(
        "thaw-1",
        records_at(frozen.serial.plus(1).value(), ""),
        thaw_of(frozen, frozen.serial.plus(1).value()),
    );
    let error = manager
        .submit(
            Command {
                payload: Payload::Batch(vec![thaw.payload]),
                ..thaw_command("batch", String::new(), thaw_of(frozen, 0))
            },
            UnixSeconds::new(400),
        )
        .expect_err("no thaw in a batch");
    assert!(
        error.to_string().contains("a command on its own"),
        "{error}"
    );
}

/// A thaw with a new record and a larger serial makes a generation that serves the record,
/// commits the thaw and marks it as both base and head, and appends it after the flip. The
/// zone is thawed, its files take changes, and an update is accepted again.
#[test]
fn a_thaw_with_a_new_record_and_a_larger_serial_serves_it() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let crate::command::Thaw::Made(applied) = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert!(holds_new(&live), "the edit serves");
    assert_eq!(example_served(&live).frozen(), None);
    let transactions = journal_of(&dir);
    let thaw = transactions.last().unwrap();
    assert_eq!(thaw.kind, zone::journal::Kind::Thaw);
    assert_eq!(thaw.sequence, frozen.sequence + 1);
    assert_eq!(
        (thaw.serial_before, thaw.serial_after),
        (frozen.serial, frozen.serial.plus(1))
    );
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws.len(), 1);
    assert_eq!(record.thaws[0].transaction(), *thaw);
    let marks = record
        .journals
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.base, marks.head);
    assert_eq!(marks.base.sequence, thaw.sequence);
    assert!(!record.unmarked.iter().any(|zone| zone == "example-test"));
    assert_eq!(
        manager.files_held(&example_test()),
        crate::command::Held::Free
    );
    manager
        .zones()
        .submit_update(command("u-after", add("after", 7)), UnixSeconds::new(500))
        .expect("a thawed zone takes an update");
    // A start reads the zone thawed.
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.frozen.is_empty());
    assert!(holds_new(&live));
}

/// A thaw whose records changed and whose serial did not move is refused, names both serials,
/// and writes nothing: the zone stays frozen. A thaw that changes no record needs no new
/// serial.
#[test]
fn a_thaw_holds_a_changed_zone_to_a_larger_serial() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let journal_bytes = std::fs::read(journal(&dir)).unwrap();
    let revision = manager.generations.current().unwrap();
    let error = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .expect_err("the serial did not move");
    let text = error.to_string();
    assert!(text.contains("takes no thaw"), "{text}");
    assert!(
        text.contains(&format!("serial {}", frozen.serial))
            && text.contains("the freeze at serial"),
        "{text}"
    );
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
    assert!(manager.control.get(&id("thaw-1")).unwrap().is_none());
    assert_eq!(example_served(&live).frozen(), Some(frozen));

    // The same records, laid out anew, are no change, and the thaw takes them at the serial
    // of the freeze.
    let (dir, manager, live, _frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(410),
            crate::ThawSerial::AsWritten,
        )
        .expect("no change needs no new serial");
    assert_eq!(example_served(&live).frozen(), None);
}

/// A thaw whose generation is made and whose append fails says so: the revision commits the
/// thaw, and the start appends it.
#[test]
fn a_thaw_whose_append_fails_says_that_the_start_finishes_it() {
    let (dir, manager, live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let crate::command::Thaw::Unfinished { applied, why } = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap()
    else {
        panic!("the thaw waits for the start");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    assert!(why.contains("a write that fails, for a test"), "{why}");
    assert!(example_served(&live).stopped().is_some());
}

/// How many copies of overwritten edits the state root of `dir` holds.
fn rescued(dir: &tempfile::TempDir) -> usize {
    std::fs::read_dir(dir.path().join("state/overwritten")).map_or(0, Iterator::count)
}

/// The start after a crash in a bumped thaw, and the first pass of the watcher: the root holds
/// the bumped text, no copy of the edit is kept, the pass imports nothing, and the zone serves
/// the bumped serial.
fn assert_bumped_after_start(dir: &tempfile::TempDir, bumped: &str, serial: u32) {
    let (manager, live, _) = restarted(dir);
    assert_eq!(std::fs::read_to_string(root_records(dir)).unwrap(), bumped);
    assert_eq!(rescued(dir), 0, "no copy of the edit");
    let running = manager.generations.current().unwrap();
    let manager = Arc::new(manager);
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(500))
        .unwrap();
    assert!(
        done.applied.is_empty(),
        "the pass imports nothing: {done:?}"
    );
    assert!(
        done.refused.is_empty(),
        "the pass refuses nothing: {done:?}"
    );
    assert_eq!(manager.generations.current().unwrap(), running);
    assert_eq!(example_served(&live).soa().serial, serial);
    assert_eq!(std::fs::read_to_string(root_records(dir)).unwrap(), bumped);
}

/// A bumped thaw binds the digest of the text that the bump replaced to its generation, and
/// its projection writes the bumped text over that text with no copy of it. A later edit of
/// another text is an edit still, and the watcher imports it. Review found the projection
/// keeping the edit at the old serial as overwritten.
#[test]
fn a_bumped_thaw_keeps_no_copy_of_the_edit_that_it_took() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let crate::command::Thaw::Made(applied) = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0, "no copy of the edit");
    let record = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    use sha2::Digest as _;
    assert_eq!(
        record.thaws[0].bumped_from,
        Some(<[u8; 32]>::from(sha2::Sha256::digest(edit.as_bytes())))
    );
    // A thaw that moves no serial binds nothing.
    let (dir_kept, manager_kept, _live_kept, frozen_kept) = frozen_serving();
    std::fs::write(
        root_records(&dir_kept),
        records_at(frozen_kept.serial.plus(5).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let crate::command::Thaw::Made(kept) = manager_kept
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    let record = manager_kept
        .recorded_generation(kept.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.thaws[0].bumped_from, None);

    // Another text after the thaw is somebody's edit: the pass takes it as one, and refuses it
    // as a hand edit of a dynamic zone, and the text stays.
    let later = records_at(
        frozen.serial.plus(7).value(),
        "new IN A 192.0.2.9\nlater IN A 192.0.2.10\n",
    );
    std::fs::write(root_records(&dir), &later).unwrap();
    let manager = Arc::new(manager);
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(500))
        .unwrap();
    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert!(
        done.refused[0].1.contains("freeze the zone first"),
        "{done:?}"
    );
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), later);
}

/// A crash after the flip of a bumped thaw and before its projection leaves the edit at the old
/// serial in the config root. The start writes the bumped text over it with no copy, and the
/// watcher imports nothing. Review found the start keeping the edit, and the next pass
/// importing it back at the old serial.
#[test]
fn a_crash_past_the_flip_of_a_bumped_thaw_keeps_the_bump() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Projection);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_bumped_after_start(&dir, &bumped, frozen.serial.plus(1).value());
}

/// A crash before the flip of a bumped thaw leaves its generation staged. The recovery of the
/// start finishes it, and its record carries the digest, so the start writes the bumped text
/// over the edit with no copy, as after the flip.
#[test]
fn a_crash_before_the_flip_of_a_bumped_thaw_keeps_the_bump() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Flip);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_bumped_after_start(&dir, &bumped, frozen.serial.plus(1).value());
}

/// `static-test`, a zone with no update policy, frozen, with an edit in the config root that
/// keeps the serial of the freeze. Gives the dir, the manager, the live pointer, the edit, its
/// bumped text and the bumped serial.
fn frozen_static() -> (
    tempfile::TempDir,
    ConfigManager,
    Arc<Live>,
    String,
    String,
    u32,
) {
    let (dir, manager, live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &id,
            id_of("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    let path = dir.path().join("config/zones/static-test/records.zone");
    let edit = format!(
        "{}hand IN A 192.0.2.86\n",
        std::fs::read_to_string(&path).unwrap()
    );
    std::fs::write(&path, &edit).unwrap();
    let bumped = edit.replace(
        &format!("( {} ", frozen.serial),
        &format!("( {} ", frozen.serial.plus(1)),
    );
    (
        dir,
        manager,
        live,
        edit,
        bumped,
        frozen.serial.plus(1).value(),
    )
}

/// The command id `text`.
fn id_of(text: &str) -> crate::command::CommandId {
    crate::command::tests::id(text)
}

/// The serial that `live` serves for `static-test`.
fn static_serial(live: &Live) -> u32 {
    (live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "static-test")
        .unwrap()
        .soa()
        .serial)
        .value()
}

/// A pass of the watcher over `manager`, which must import nothing and refuse nothing.
fn quiet_pass(manager: ConfigManager) -> Arc<ConfigManager> {
    let manager = Arc::new(manager);
    let running = manager.generations.current().unwrap();
    let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(500))
        .unwrap();
    assert!(
        done.applied.is_empty(),
        "the pass imports nothing: {done:?}"
    );
    assert!(
        done.refused.is_empty(),
        "the pass refuses nothing: {done:?}"
    );
    assert_eq!(manager.generations.current().unwrap(), running);
    manager
}

/// For a zone with no update policy, a crash after the flip of a bumped thaw and before its
/// projection: the start writes the bumped text, the watcher imports nothing at the old serial,
/// and the zone serves the bumped serial. Review found the import at the old serial untested.
#[test]
fn a_crash_past_the_flip_of_a_bumped_thaw_of_a_static_zone_keeps_the_bump() {
    let (dir, manager, _live, edit, bumped, serial) = frozen_static();
    let path = dir.path().join("config/zones/static-test/records.zone");
    crate::command::CRASH_BEFORE
        .with(|crash| crash.set(Some(crate::command::CrashBefore::Projection)));
    let thawed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.zones().thaw(
            &zone::ZoneId::new("static-test").unwrap(),
            id_of("thaw-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
    }));
    assert!(thawed.is_err());
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edit);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
    quiet_pass(manager);
    assert_eq!(static_serial(&live), serial);
}

/// A projection of a bumped thaw that fails, as on a full disk, leaves the edit at the old
/// serial in the config root of a running server. The pass of the watcher takes it as the
/// unfinished write of this server, not as an edit, imports nothing and puts the bumped text
/// back. Review found the watcher importing it at the old serial.
#[test]
fn a_bumped_thaw_whose_projection_fails_is_not_imported_back() {
    let (dir, manager, live, edit, bumped, serial) = frozen_static();
    let path = dir.path().join("config/zones/static-test/records.zone");
    crate::command::FAIL_NEXT_PROJECTION.with(|fail| fail.set(true));
    let crate::command::Thaw::Made(_) = manager
        .zones()
        .thaw(
            &zone::ZoneId::new("static-test").unwrap(),
            id_of("thaw-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edit);
    quiet_pass(manager);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
    assert_eq!(static_serial(&live), serial);
}

/// The binding of the text that a bump replaced ends once the record holds the bumped text:
/// the old text written back after the projection is an edit again. A start leaves it, and a
/// later projection keeps a copy of it. Review found it written over with no copy.
#[test]
fn the_old_text_after_the_projection_of_a_bumped_thaw_is_an_edit() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    let crate::command::Thaw::Made(applied) = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    std::fs::write(root_records(&dir), &edit).unwrap();
    drop(manager);
    let (manager, _live, _) = restarted(&dir);
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_eq!(rescued(&dir), 0);
    let generation = manager
        .recorded_generation(applied.revision)
        .unwrap()
        .unwrap();
    manager
        .project(&generation, crate::command::Overwrite::Edits)
        .unwrap();
    assert_eq!(rescued(&dir), 1, "the edit is kept");
}

/// The applier holds the bump of a thaw to what the thaw read, whoever sends it: a digest of a
/// text that the config root does not hold, and a staged text that changes more than the
/// serial, are refused. The thaw with the right digest and the serial alone moved goes
/// through. Review found `bumped_from` unchecked.
#[test]
fn the_applier_holds_the_bump_of_a_thaw_to_the_text_it_replaced() {
    use sha2::Digest as _;
    let (dir, manager, live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let next = frozen.serial.plus(1);
    let digest = |text: &str| <[u8; 32]>::from(sha2::Sha256::digest(text.as_bytes()));
    let bound = |replaced| crate::generation::ThawRecord {
        bumped_from: Some(replaced),
        ..thaw_of(frozen, next.value())
    };
    let revision = manager.generations.current().unwrap();
    for (number, (thaw, records, says)) in [
        (
            bound(digest("a text the root does not hold")),
            bumped.clone(),
            "does not hold",
        ),
        (
            bound(digest(&edit)),
            format!("{bumped}more IN A 192.0.2.11\n"),
            "only its serial moved",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let error = manager
            .submit(
                thaw_command(&format!("thaw-{number}"), records, thaw),
                UnixSeconds::new(400),
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }
    manager
        .submit(
            thaw_command("thaw-right", bumped, bound(digest(&edit))),
            UnixSeconds::new(410),
        )
        .unwrap();
    assert!(example_served(&live).frozen().is_none());
}

/// With the record of what this server wrote gone, a start after a crash in a bumped thaw, past
/// the flip or before it, writes the bumped text over the edit that the thaw took, and leaves
/// every other path of the config root as it is. Review found the start leaving the edit.
#[test]
fn a_start_with_no_record_writes_the_bump_alone() {
    for at in [
        crate::command::CrashBefore::Projection,
        crate::command::CrashBefore::Flip,
    ] {
        let (dir, manager, _live, frozen) = frozen_serving();
        let (_edit, bumped) = bump_edit(&dir, frozen);
        thaw_crashing(manager, at);
        std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
        let server = dir.path().join("config/server.toml");
        std::fs::write(&server, "# an edit by hand\n").unwrap();
        let (_manager, _live, _) = restarted(&dir);
        assert_eq!(
            std::fs::read_to_string(root_records(&dir)).unwrap(),
            bumped,
            "{at:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&server).unwrap(),
            "# an edit by hand\n",
            "{at:?}"
        );
        assert_eq!(rescued(&dir), 0, "{at:?}");
    }
}

/// The same start, with a save that comes in the last moment before the write. The bumped text
/// lands, and the save is in `overwritten`. Where it can have no copy, the log says that the text
/// was written and names the hidden file of the save. Break: take a save with no copy for a write
/// that failed.
#[test]
fn a_start_with_no_record_keeps_a_save_right_before_its_write() {
    for copied in [true, false] {
        let (dir, manager, _live, frozen) = frozen_serving();
        let (_edit, bumped) = bump_edit(&dir, frozen);
        thaw_crashing(manager, crate::command::CrashBefore::Projection);
        let state = dir.path().join("state");
        std::fs::remove_file(state.join("projected.toml")).unwrap();
        if !copied {
            std::os::unix::fs::symlink(state.join("nowhere"), state.join("overwritten")).unwrap();
        }
        let saved = std::rc::Rc::new(std::cell::Cell::new(false));
        let fired = std::rc::Rc::clone(&saved);
        let hooked = crate::walk::hook(move |path, at| {
            if at == crate::walk::Point::Renaming
                && path.ends_with("config/zones/example-test/records.zone")
                && !fired.replace(true)
            {
                std::fs::write(path, "; saved late\n").unwrap();
            }
        });
        let said = crate::testing::informed(|| {
            let _ = restarted(&dir);
        });
        drop(hooked);
        assert!(saved.get(), "the hook never ran");
        assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), bumped);
        assert!(said.contains("wrote the serial of a bumped thaw"), "{said}");
        assert!(!said.contains("could not write the serial"), "{said}");
        assert_eq!(
            said.contains("a save that this write took away has no copy"),
            !copied,
            "{said}"
        );
        assert_eq!(rescued(&dir), usize::from(copied));
        let zone = dir.path().join("config/zones/example-test");
        let left: Vec<_> = std::fs::read_dir(zone)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| crate::walk::name_behind(name).is_some())
            })
            .collect();
        assert_eq!(left.len(), usize::from(!copied), "{left:?}");
        for path in left {
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "; saved late\n");
            assert!(said.contains(&path.display().to_string()), "{said}");
        }
    }
}

/// A crash before the record of a bumped thaw writes nothing: the start finds the zone frozen
/// and the edit in the config root, and a thaw with the bump then takes it.
#[test]
fn a_crash_before_the_record_of_a_bumped_thaw_writes_nothing() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Record);
    let (manager, live, _) = restarted(&dir);
    assert!(example_served(&live).frozen().is_some(), "still frozen");
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), edit);
    assert_eq!(rescued(&dir), 0);
    let crate::command::Thaw::Made(_) = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(410),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    assert_eq!(std::fs::read_to_string(root_records(&dir)).unwrap(), bumped);
    assert_eq!(rescued(&dir), 0);
}

/// `--serial-bump` thaws an edit whose serial did not move: the SOA line takes the next serial
/// by the scheme of the zone, and the rest of the text stays as written. An edit whose serial
/// is ahead already, and an edit that changes no record, keep the serial as written.
#[test]
fn a_serial_bump_moves_only_the_serial_of_the_file() {
    let (dir, manager, live, frozen) = frozen_serving();
    let edit = records_at(
        frozen.serial.value(),
        "; kept by hand\nnew IN A 192.0.2.9\n",
    );
    std::fs::write(root_records(&dir), &edit).unwrap();
    let crate::command::Thaw::Made(applied) = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap()
    else {
        panic!("the thaw is made");
    };
    let next = frozen.serial.plus(1);
    assert_eq!(example_served(&live).soa().serial, next);
    assert!(holds_new(&live));
    let written = std::fs::read_to_string(
        manager
            .generations
            .directory(applied.revision)
            .join("zones/example-test/records.zone"),
    )
    .unwrap();
    assert_eq!(
        written,
        edit.replace(&format!("( {} ", frozen.serial), &format!("( {next} ")),
        "only the serial moves"
    );
    // The config root holds the moved serial too, so the next pass of the watcher reads no
    // edit that puts the old serial back.
    assert_eq!(
        std::fs::read_to_string(root_records(&dir)).unwrap(),
        written
    );

    // A serial ahead already stays as written.
    let (dir, manager, live, frozen) = frozen_serving();
    let ahead = frozen.serial.plus(5);
    std::fs::write(
        root_records(&dir),
        records_at(ahead.value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, ahead);

    // No change of the records needs no new serial.
    let (dir, manager, live, frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(root_records(&dir), format!("; laid out by hand\n{text}")).unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, frozen.serial);

    // A serial written below the freeze moves to the serial after the freeze, not after the
    // one written.
    let (dir, manager, live, frozen) = frozen_serving();
    let below = frozen.serial.minus(1).value();
    std::fs::write(
        root_records(&dir),
        records_at(below, "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::Bump,
        )
        .unwrap();
    assert_eq!(example_served(&live).soa().serial, frozen.serial.plus(1));
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    assert!(
        text.contains(&format!("( {} ", frozen.serial.plus(1))),
        "{text}"
    );
}

/// An edit that adds an ANAME alone changes the records of the zone: at the serial of the
/// freeze it is refused, and `--serial-bump` moves the serial and serves the ANAME.
#[test]
fn an_aname_alone_is_a_change_of_the_records() {
    let (dir, manager, live, frozen) = frozen_serving();
    let text = std::fs::read_to_string(root_records(&dir)).unwrap();
    std::fs::write(
        root_records(&dir),
        format!("{text}www IN ANAME ns.example.test.\n"),
    )
    .unwrap();
    let error = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .expect_err("an ANAME is a change");
    assert!(error.to_string().contains("serial did not move"), "{error}");
    assert!(example_served(&live).frozen().is_some());
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(410),
            crate::ThawSerial::Bump,
        )
        .unwrap();
    let served = example_served(&live);
    assert_eq!(served.soa().serial, frozen.serial.plus(1));
    assert_eq!(served.anames().len(), 1);
    assert_eq!(served.frozen(), None);
}

/// A keyed freeze or thaw that the manager refuses, a freeze that stands, and a thaw of a zone
/// that is not frozen are each recorded as failed under the id, so the key never applies
/// later. The same refusals without a key record nothing. Review found the keyed ones
/// recording nothing.
#[test]
fn a_keyed_freeze_or_thaw_keeps_its_refusal() {
    let (_dir, manager, _live) = serving();
    let zone = example_test();
    let failed = |name: &str| {
        let row = manager.control.get(&id(name)).unwrap().expect("a row");
        assert_eq!(row.state, CommandState::Failed, "{name}");
        row.problem.unwrap()
    };
    let thawed = manager
        .zones()
        .thaw_keyed(
            &zone,
            id("thaw-k"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
    assert!(failed("thaw-k").contains("not frozen"));
    manager
        .zones()
        .freeze(
            &zone,
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(310),
        )
        .unwrap();
    let again = manager
        .zones()
        .freeze_keyed(
            &zone,
            id("freeze-k"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    assert!(
        matches!(again, crate::command::Freeze::Already(_)),
        "{again:?}"
    );
    assert!(failed("freeze-k").contains("frozen already"));
    let plain = manager
        .zones()
        .freeze(
            &zone,
            id("freeze-p"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(330),
        )
        .unwrap();
    assert!(
        matches!(plain, crate::command::Freeze::Already(_)),
        "{plain:?}"
    );
    assert!(manager.control.get(&id("freeze-p")).unwrap().is_none());
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(zone.clone(), Arc::from("a damaged tail"))
    });
    let error = manager
        .zones()
        .thaw_keyed(
            &zone,
            id("thaw-s"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(340),
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a stopped zone");
    assert!(failed("thaw-s").contains("stopped"), "{error}");
    manager
        .zones()
        .freeze_keyed(
            &zone,
            id("freeze-s"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(350),
        )
        .expect_err("a stopped zone");
    assert!(failed("freeze-s").contains("stopped"));
    manager
        .zones()
        .freeze(
            &zone,
            id("freeze-q"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(360),
        )
        .expect_err("a stopped zone");
    assert!(manager.control.get(&id("freeze-q")).unwrap().is_none());
}

/// How a restore takes each frozen journal of the state root of `manager`, as it reads them.
pub(super) fn at_restore(
    manager: &ConfigManager,
) -> Vec<(zone::ZoneId, zone_store::journal::FrozenAtRestore)> {
    let journals = zone_store::journal::frozen_zones(&manager.roots.state.path).unwrap();
    manager.stopped().frozen_at_restore(journals).unwrap()
}

/// How a restore takes each frozen journal: a zone that the running revision holds, whose
/// journal reads whole, is held; a damaged frame after the freeze, a thaw that waits, and a
/// zone that the running revision does not hold are not.
#[test]
fn a_restore_holds_only_a_frozen_zone_that_a_thaw_takes() {
    use zone_store::journal::FrozenAtRestore;
    let (dir, manager, _live, frozen) = frozen_serving();
    assert_eq!(
        at_restore(&manager),
        [(example_test(), FrozenAtRestore::Held(frozen))]
    );
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut damaged = bytes.clone();
    damaged.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &damaged).unwrap();
    assert_eq!(
        at_restore(&stopped(&dir)),
        [(example_test(), FrozenAtRestore::Damaged(frozen))]
    );
    std::fs::write(journal(&dir), &bytes).unwrap();

    // A thaw whose append failed waits for the start.
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    drop(manager);
    assert_eq!(
        at_restore(&stopped(&dir)),
        [(example_test(), FrozenAtRestore::Waiting(frozen))]
    );

    // A frozen zone that a generation deleted, by a path that the check refuses, leaves an
    // orphan journal.
    let (_dir, manager, _live, frozen) = frozen_serving();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            generation(
                &manager,
                "gone",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: zone_file("example-test", "zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: zone_file("example-test", "records.zone"),
                    },
                ]),
                450,
            );
        });
    });
    assert_eq!(
        at_restore(&manager),
        [(example_test(), FrozenAtRestore::Orphan(frozen))]
    );
}

/// A thaw of a zone that cannot take one changes nothing: a zone that is not frozen is the
/// answer [`crate::Thaw::NotFrozen`], and records no command. An edit that does not read,
/// which names its line, an edit that turns the zone off, a directory with no `records.zone`,
/// and an id that the ledger holds already are refused before anything is written.
#[test]
fn a_thaw_of_a_zone_that_cannot_take_one_is_refused() {
    let (_dir, manager, _live) = serving();
    let thawed = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::AsWritten,
        )
        .expect("an answer");
    assert!(matches!(thawed, crate::Thaw::NotFrozen), "{thawed:?}");
    assert!(manager.command_of(&id("thaw-1")).unwrap().is_none());

    let cases: [(&str, &str, &str); 3] = [
        (
            "records.zone",
            "@ IN SOA not a record at all\n",
            "records.zone",
        ),
        (
            "zone.toml",
            "enabled = false\nname = \"example.test\"\n",
            "turns the zone off",
        ),
        ("records.zone", "", "no records.zone"),
    ];
    for (file, text, says) in cases {
        let (dir, manager, live, frozen) = frozen_serving();
        let path = dir.path().join("config/zones/example-test").join(file);
        match text {
            "" => std::fs::remove_file(&path).unwrap(),
            text => std::fs::write(&path, text).unwrap(),
        }
        let revision = manager.generations.current().unwrap();
        let error = manager
            .zones()
            .thaw(
                &example_test(),
                id("thaw-1"),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(400),
                crate::ThawSerial::AsWritten,
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{says}");
        assert_eq!(example_served(&live).frozen(), Some(frozen), "{says}");
    }
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let error = manager
        .zones()
        .thaw(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");

    // What the freeze refuses, the thaw refuses: a zone held stopped, a zone whose last update
    // did not settle, and an unfinished command that a start settles first.
    let refuses = |manager: &ConfigManager, says: &str| {
        let error = manager
            .zones()
            .thaw(
                &example_test(),
                id("thaw-9"),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(400),
                crate::ThawSerial::AsWritten,
            )
            .expect_err(says);
        assert!(error.to_string().contains(says), "{says}: {error}");
    };
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    refuses(&manager, "is stopped");
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager.set_head(
        &example_test(),
        Head::Unsettled {
            known: JournalPlace {
                journal: [1; 16],
                sequence: 0,
            },
        },
    );
    refuses(&manager, "did not settle");
    let (_dir, manager, _live, _frozen) = frozen_serving();
    manager
        .control
        .record_without_revision(
            &id("waiting"),
            &operator(),
            &tadoru_core::Acting::server(),
            "an update",
            &["example-test"],
            UnixSeconds::new(390),
        )
        .unwrap();
    refuses(&manager, "a start settles it first");
}

/// A thaw whose transaction cannot be appended after the flip is committed all the same: the
/// zone is stopped with the reason, and every later generation of this process is refused
/// until a restart, which says so.
#[test]
fn a_thaw_that_cannot_be_appended_stops_the_zone_and_holds_back_generations() {
    let (dir, manager, live, frozen) = frozen_serving();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let applied = manager
        .submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(400),
        )
        .unwrap();
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    let reason = example_served(&live).stopped().unwrap().to_string();
    assert!(reason.contains("the next start appends it"), "{reason}");
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Freeze
    );
    let refused = manager
        .submit(
            Command {
                id: id("later"),
                origin: operator(),
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: note(),
            },
            UnixSeconds::new(500),
        )
        .expect_err("no generation after it");
    assert!(
        refused.to_string().contains("Restart the server"),
        "{refused}"
    );
}

/// A thaw takes a new apex with the records of the new name, because a frozen zone holds no
/// transaction past its base: the zone answers for the new name at the thaw.
#[test]
fn a_thaw_takes_a_new_apex_with_its_records() {
    let (dir, manager, live, frozen) = frozen_serving();
    let zone_dir = dir.path().join("config/zones/example-test");
    std::fs::write(
        zone_dir.join("zone.toml"),
        "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
    )
    .unwrap();
    std::fs::write(
        zone_dir.join("records.zone"),
        format!(
            "$TTL 300\n\
             @  IN SOA ns.other.test. admin.other.test. ( {} 3600 600 604800 300 )\n\
             @  IN NS  ns.other.test.\n\
             ns IN A   192.0.2.1\n",
            frozen.serial.plus(1)
        ),
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let served = example_served(&live);
    assert_eq!(served.apex().to_string(), "other.test.");
    assert_eq!(served.frozen(), None);
}

/// A static zone with an `$INCLUDE` freezes and thaws: an unrelated command during the freeze
/// passes, the thaw serves the edited include, and the zone stays static.
#[test]
fn a_static_zone_with_an_include_freezes_and_thaws() {
    let (dir, manager, live) = serving();
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/inc-test/{name}")),
        content: content.into(),
    };
    let records = |serial: u32| {
        format!(
            "$TTL 300\n\
             @  IN SOA ns.inc.test. admin.inc.test. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.inc.test.\n\
             $INCLUDE extra.zone\n"
        )
    };
    generation(
        &manager,
        "add-inc",
        Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"inc.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file("records.zone", &records(1)),
            file("extra.zone", "ns IN A 192.0.2.1\n"),
        ]),
        150,
    );
    let inc = zone::ZoneId::new("inc-test").unwrap();
    manager
        .zones()
        .freeze(
            &inc,
            id("freeze-inc"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(200),
        )
        .unwrap();
    generation(&manager, "note", note(), 210);
    let root = dir.path().join("config/zones/inc-test");
    std::fs::write(root.join("records.zone"), records(2)).unwrap();
    std::fs::write(
        root.join("extra.zone"),
        "ns IN A 192.0.2.1\nadded IN A 192.0.2.7\n",
    )
    .unwrap();
    manager
        .zones()
        .thaw(
            &inc,
            id("thaw-inc"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &inc)
        .unwrap()
        .clone();
    let added = dns_proto::Name::from_text("added.inc.test").unwrap();
    assert!(served.holds().any(|record| record.name == added));
    assert!(served.policy().is_none(), "still static");
    assert_eq!(served.frozen(), None);
}

/// The hold of a thaw that waits is read from the running generation and the journal, not from
/// the memory of the process that made it. A manager opened again without its recovery, as the
/// command line opens one, and a manager whose recovery could not append the thaw, refuse every
/// change of the configuration, and a freeze and a thaw of the zone, so the record that holds
/// the thaw stays the one that runs. A start that appends it lets them through, and the zone
/// serves thawed.
#[test]
fn a_thaw_that_waits_holds_back_every_change_in_every_process() {
    let (dir, _frozen) = thaw_not_appended();
    let held_back = |manager: &ConfigManager, now: i64| {
        let error = manager
            .submit(
                crate::command::tests::command("later", note()),
                UnixSeconds::new(now),
            )
            .expect_err("a thaw waits");
        assert!(error.to_string().contains("waits for the start"), "{error}");
    };
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    held_back(&manager, 500);
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(510),
        )
        .expect_err("a thaw waits");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    let error = manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(520),
            crate::ThawSerial::AsWritten,
        )
        .expect_err("a thaw waits");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    drop(manager);

    // The recovery tries the thaw twice: before the commands without a revision, and after
    // its loop. Neither appends it here.
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    crate::command::zone_files::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    assert!(
        manager
            .recover(UnixSeconds::new(530))
            .unwrap()
            .thawed
            .is_empty()
    );
    held_back(&manager, 540);
    drop(manager);

    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(holds_new(&live));
    manager
        .submit(
            crate::command::tests::command("later", note()),
            UnixSeconds::new(600),
        )
        .expect("the thaw is in the journal");
}

/// A thaw that the last run committed and did not append is in the journal before the recovery
/// scans the journals for the commands that wait. The scan counts the marks of the running
/// generation, and the head of a thaw generation is the thaw. So a scan before the append read
/// the journal of the zone as lost, and kept a command of that zone at `received` for one more
/// start. Now the same start decides it: no journal holds it, so it is discarded.
#[test]
fn the_recovery_appends_a_waiting_thaw_before_it_scans() {
    let (dir, _frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager
        .control
        .record_without_revision(
            &id("u1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(450),
        )
        .unwrap();
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(recovered.waiting.is_empty(), "{recovered:?}");
    assert_eq!(recovered.discarded, [id("u1")]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// Where the read of the running generation before the scan fails for a moment, the thaw goes
/// into the journal after the loop all the same, when the generation reads again. The update of
/// the zone then waits for the next start, as before this order, and the zone serves thawed.
/// Review found the second try skipped.
#[test]
fn a_failed_read_before_the_scan_does_not_skip_the_thaw() {
    let (dir, _frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager
        .control
        .record_without_revision(
            &id("u1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(450),
        )
        .unwrap();
    crate::command::zone_files::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(true));
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    crate::command::zone_files::thaw::FAIL_RUNNING_THAWS.with(|fail| fail.set(false));
    assert_eq!(recovered.thawed, [example_test()], "{recovered:?}");
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// A thaw that the last run left staged, before the flip of its generation, is activated by the
/// recovery and appended in the same start, before the scan of the commands that wait. Every
/// command with a revision comes first in the list of the recovery, so the generation that the
/// scan reads is the thaw's. An update of the zone with no transaction is then decided, and
/// discarded, in that start.
#[test]
fn a_thaw_left_staged_is_appended_before_the_scan() {
    let (dir, manager, _live, frozen) = frozen_serving();
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            thaw_command(
                "thaw-1",
                records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
                thaw_of(frozen, frozen.serial.plus(1).value()),
            ),
            UnixSeconds::new(400),
        )
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the thaw crashed before its flip");
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let row = manager.control.get(&id("thaw-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Staged);
    manager
        .control
        .record_without_revision(
            &id("u1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(450),
        )
        .unwrap();
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert_eq!(recovered.finished, [id("thaw-1")], "{recovered:?}");
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(recovered.waiting.is_empty(), "{recovered:?}");
    assert_eq!(recovered.discarded, [id("u1")]);
    assert_eq!(
        journal_of(&dir).last().unwrap().kind,
        zone::journal::Kind::Thaw
    );
}

/// The start finishes a thaw whose generation is active and whose transaction is missing: it
/// appends the thaw before the replay, and the zone serves thawed. A start after that finds the
/// thaw in the journal and leaves it.
#[test]
fn the_start_appends_a_thaw_that_its_journal_lacks() {
    let (dir, frozen) = thaw_not_appended();
    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert_eq!(
        *journal_of(&dir).last().unwrap(),
        thaw_of(frozen, frozen.serial.plus(1).value()).transaction()
    );
    let served = example_served(&live);
    assert!(served.stopped().is_none() && served.frozen().is_none());
    assert!(holds_new(&live));
    manager
        .zones()
        .submit_update(command("u-after", add("after", 7)), UnixSeconds::new(500))
        .expect("a thawed zone takes an update");
    drop(manager);
    let (_manager, _live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
}

/// A journal that does not wait for the thaw of the generation is left to the replay, which
/// stops the zone: one that ends in another thaw of the freeze, and one past whose freeze the
/// ledger knows a transaction.
#[cfg(debug_assertions)]
#[test]
fn the_start_leaves_a_journal_that_does_not_wait_for_the_thaw() {
    let (dir, frozen) = thaw_not_appended();
    let other = crate::generation::ThawRecord {
        time: 1,
        ..thaw_of(frozen, frozen.serial.plus(1).value())
    };
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    append_marks(&dir, &manager, &[other.transaction()]);
    drop(manager);
    let (_manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());

    // A journal past whose freeze the ledger knows a transaction lost it, and takes no thaw.
    let (dir, frozen) = thaw_not_appended();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    manager
        .control
        .record_highest(state::JournalPlace {
            journal: reading.header.id.octets(),
            sequence: frozen.sequence + 1,
        })
        .unwrap();
    drop(manager);
    let (_manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());
}

/// A crash after the stage of the generation of a thaw and before its flip: the start activates
/// the staged generation, then appends the thaw, and the zone serves thawed. A crash before the
/// stage leaves the zone frozen.
#[cfg(debug_assertions)]
#[test]
fn the_start_finishes_a_staged_thaw() {
    let (dir, manager, _live, frozen) = frozen_serving();
    // Before the stage: nothing but the edit in the config root.
    std::fs::write(
        dir.path().join("config/zones/example-test/records.zone"),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    drop(manager);
    let (manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert_eq!(example_served(&live).frozen(), Some(frozen));

    // Staged, recorded as staged, and the pointer not moved.
    let thaw = thaw_of(frozen, frozen.serial.plus(1).value());
    let current = manager.generations.current().unwrap().unwrap();
    let mut files = manager.current_files(Some(current)).unwrap();
    files.insert(
        std::path::PathBuf::from("zones/example-test/records.zone"),
        (
            records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n").into_bytes(),
            crate::generation::Scope::Shared,
        ),
    );
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let mark = thaw.mark(reading.header.id.octets()).unwrap();
    let mut marks = marks_of(&manager, current.value());
    marks.unmarked.retain(|zone| zone != "example-test");
    marks.zones.retain(|marks| marks.zone != "example-test");
    marks.zones.push(crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: mark,
        head: mark,
    });
    marks.thaws = vec![thaw.clone()];
    let state::Outcome::Recorded(revision) = manager
        .control
        .record(
            &id("thaw-staged"),
            &operator(),
            &tadoru_core::Acting::server(),
            "thaw",
            UnixSeconds::new(450),
        )
        .unwrap()
    else {
        panic!("recorded");
    };
    let staged = manager
        .generations
        .stage_with_marks(revision, Some(current), &files, Vec::new(), marks)
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .stage_again_for_tests(&id("thaw-staged"), &generation.to_bytes().unwrap());
    drop(manager);
    let (manager, live, recovered) = started(&dir);
    assert_eq!(recovered.finished, [id("thaw-staged")]);
    assert_eq!(recovered.thawed, [example_test()]);
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
    assert!(holds_new(&live));
    assert_eq!(example_served(&live).frozen(), None);
}

/// A freeze frame at the end of the journal of `example-test` in `dir`, at the serial of its
/// last transaction, as a freeze of another process left it.
fn append_freeze_by_hand(dir: &tempfile::TempDir) {
    let serial = last_serial(dir);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut opened, reading) = Journal::open(&zones, &example_test()).unwrap();
    opened
        .append(&Transaction::freeze(
            reading.sequence() + 1,
            Serial::new(serial),
            250,
            [9; 16],
        ))
        .unwrap();
}

/// The way out of a frozen zone that serves its files: the refusal names the thaw and not
/// `not_named`, the thaw lands, and then the freeze lands.
fn thaw_then_freeze(manager: &ConfigManager, not_named: &str) {
    let refused = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.contains("which stands, so thaw the zone first: `tadoru zone thaw example-test`"),
        "{refused}"
    );
    assert!(!refused.contains(not_named), "{refused}");
    assert!(matches!(
        manager.zones().thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(310),
            crate::ThawSerial::AsWritten,
        ),
        Ok(crate::command::Thaw::Made(_))
    ));
    assert!(matches!(
        manager.zones().freeze(
            &example_test(),
            id("freeze-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(320)
        ),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A listed zone whose journal ends in a freeze that stands takes no checkpoint, so the refusal
/// of its freeze names the thaw first, and not the checkpoint; the thaw, then the freeze, land.
/// Break: name the checkpoint for a frozen listed zone, as before.
#[test]
fn a_freeze_of_a_frozen_listed_zone_names_the_thaw() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    append_freeze_by_hand(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("unmarked"), "control");
    let checkpoint = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(305),
        )
        .map(drop)
        .expect_err("control: a frozen zone takes no checkpoint")
        .to_string();
    assert!(checkpoint.contains("frozen"), "{checkpoint}");
    thaw_then_freeze(&manager, "zone checkpoint");
}

/// A zone whose journal the ledger does not say was made while the revision was served, and
/// that ends in a freeze that stands, takes no remake, so the refusal of its freeze names the
/// thaw first, and not the remake; the thaw, then the freeze, land. Break: name the remake for
/// a frozen journal, as before.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_of_a_frozen_journal_not_made_while_served_names_the_thaw() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    append_freeze_by_hand(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("made while"), "control");
    let remake = manager
        .stopped()
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("control: a remake drops the freeze")
        .to_string();
    assert!(remake.contains("would drop it"), "{remake}");
    thaw_then_freeze(&manager, "journal remake");
}
