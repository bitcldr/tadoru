//! The marks of a generation and the ledger: what they say of a journal, and when they stop a zone.

use super::*;

/// A journal in place of a zone with no anchor, which the ledger records out of place, is
/// recorded in place by `bound` before the update appends to it. The journal was made under
/// revision 99, which does not run, so `bound` reads no chain. An update that `bound` refuses,
/// because the zone served lacks a transaction of the journal, records nothing in place. Nor
/// does a row of another zone with the id of the journal in the file.
#[cfg(debug_assertions)]
#[test]
fn a_journal_of_a_zone_with_no_anchor_is_recorded_in_place_before_its_append() {
    for case in ["appended", "refused", "another zone"] {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let zone = if case == "another zone" {
            "other-zone"
        } else {
            "example-test"
        };
        manager
            .control
            .record_journal(header.id.octets(), zone, 0, [0; 32], Revision::new(99))
            .unwrap();
        let mut made = Journal::create(&zones, &header).unwrap();
        if case == "refused" {
            made.append(&Transaction {
                kind: Kind::Change,
                sequence: 1,
                serial_before: Serial::new(1),
                serial_after: Serial::new(2),
                time: 1,
                command: command_digest(&id("u0")),
                removed: Vec::new(),
                added: Vec::new(),
                noted: Vec::new(),
            })
            .unwrap();
        }
        drop(made);
        let result = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200));
        let row = manager
            .control
            .journal(header.id.octets())
            .unwrap()
            .unwrap();
        match case {
            "appended" => {
                result.unwrap();
                let place = manager.control.places_of(&id("u1")).unwrap()[0];
                assert_eq!(place.journal, header.id.octets());
                assert!(row.in_place, "{case}");
            }
            "refused" => {
                let error = result.expect_err("the zone served lacks a transaction");
                assert!(error.to_string().contains("does not hold"), "{error}");
                assert!(!row.in_place, "{case}");
            }
            _ => assert!(!row.in_place, "{case}"),
        }
    }
}

/// The check of a generation keeps a head `Unsettled`, as the start does.
#[test]
fn a_generation_keeps_an_unsettled_head() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the update set a head");
    };
    let unsettled = Head::Unsettled { known: place };
    manager.set_head(&example_test(), unsettled);
    generation(&manager, "note", note(), 300);
    assert_eq!(manager.head(&example_test()), Some(unsettled));
}

/// A rollback over a ledger that cannot give the chain lists a zone whose journal is missing
/// and whose directory is there, as a generation that follows the parent does.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_over_a_ledger_that_cannot_answer_lists_a_missing_journal() {
    let (dir, manager, _live) = serving();
    generation(&manager, "n1", note_at("one"), 150);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    std::fs::create_dir_all(zones.join("example-test")).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
        .unwrap();
    // The marks alone: the replay refuses a generation over a ledger that fails.
    generation_of_files(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        300,
    );
    let (journals, unmarked) = running_record(&manager);
    assert!(journals.is_empty(), "{journals:?}");
    assert_eq!(unmarked, ["example-test"]);
}

/// A zone that the running generation lists as unmarked, whose journal is gone, is a lost
/// journal too.
#[test]
fn a_missing_journal_of_an_unmarked_zone_is_lost() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    std::fs::remove_file(journal(&dir)).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(400))
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal(&dir).exists());
}

/// The applier records the revision served when it makes a journal. A journal made before a
/// generation that changed the records, missing when that generation was made and back since,
/// is listed by the next generation rather than marked onto the new records.
#[test]
fn a_journal_back_from_before_the_parent_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    let (dir, manager, _live) = serving();
    let served = manager.generations.current().unwrap().unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let path = journal(&dir);
    let (header, _) = Header::read(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        Some(served)
    );

    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(
        &manager,
        "edit",
        crate::command::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    std::fs::rename(&aside, &path).unwrap();
    generation(&manager, "note", note(), 400);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// The ordinary first marking, with no record by hand: the applier makes the journal and
/// records the revision served, and the next generation, which leaves the zone alone, marks the
/// journal from its base to its head.
#[test]
fn the_next_generation_marks_a_journal_the_applier_made() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    let marks = &record.journals[..];
    assert_eq!(marks.len(), 1);
    assert_eq!(
        (
            marks[0].zone.as_str(),
            marks[0].base.sequence,
            marks[0].head.sequence
        ),
        ("example-test", 0, 1)
    );
}

/// The applier records the revision served, not the one the pointer names. Where the commit of
/// a generation that changed the records did not return, the live snapshot still serves the
/// revision before it, a journal made then records that revision, and the next generation
/// lists the zone rather than marks the journal onto records that do not hold it.
#[test]
fn a_journal_made_after_a_publish_that_did_not_return_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let armed = Arc::new(AtomicBool::new(false));
    let manager = {
        let armed = Arc::clone(&armed);
        manager
            .with_live(Arc::clone(&live))
            .with_commit(Box::new(move |_: &settings::Snapshot| {
                if armed.swap(false, Ordering::SeqCst) {
                    panic!("a commit hook that fails once");
                }
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    armed.store(true, Ordering::SeqCst);
    let edited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command(
                "edit",
                crate::command::tests::replace("zones/example-test/records.zone", &at_two),
            ),
            UnixSeconds::new(150),
        )
    }));
    assert!(edited.is_err());
    assert_eq!(live.revision(), 1);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(2))
    );
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        Some(Revision::new(1)),
        "the revision served"
    );
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A journal missing where the record of the running revision marks it is unknown, and not 0,
/// where the ledger holds no row of it in place either.
#[cfg(debug_assertions)]
#[test]
fn the_gauge_does_not_count_a_marked_journal_that_is_missing() {
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live) = serving();
    let id = example_test();
    let count = || manager.zones().journal_transactions().get(&id).copied();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 201);
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(
        marks_at(&manager, running.value()).0.is_some(),
        "the record marks the zone"
    );
    assert_eq!(count(), Some(Count(2)));
    std::fs::remove_file(journal(&dir)).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute_batch("UPDATE journals SET in_place = 0")
        .unwrap();
    assert_eq!(count(), Some(Unknown), "a marked journal, missing");
}

/// Each mark rebuilds one state. Freeze, edit, thaw, update and checkpoint, then roll back:
/// to the generation of the freeze, the zone holds the records before the edit, and to the
/// generation of the thaw, the records after it.
#[test]
fn each_mark_rebuilds_one_state() {
    let (dir, manager, live, frozen) = frozen_serving();
    let at_freeze = manager.generations.current().unwrap().unwrap();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    let crate::command::Thaw::Made(thawed) = manager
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
    let thawed = thawed.revision;
    manager
        .zones()
        .submit_update(command("u-after", add("after", 7)), UnixSeconds::new(410))
        .unwrap();
    assert!(matches!(
        manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                UnixSeconds::new(420)
            )
            .unwrap(),
        crate::command::Checkpointed::Made(_)
    ));
    generation(
        &manager,
        "back-to-freeze",
        Payload::Rollback { to: at_freeze },
        500,
    );
    assert!(!holds_new(&live), "the records before the edit");
    generation(
        &manager,
        "back-to-thaw",
        Payload::Rollback { to: thawed },
        510,
    );
    assert!(holds_new(&live), "the records after the edit");
}

/// A journal cut to its header, whose id the ledger or this process knows past that header, is
/// not marked as an empty journal under records that changed: its transactions can come back
/// and move the marks forward onto records that do not hold them. The witness is the ledger's
/// highest sequence, or the head of this process where the outcome was not written.
#[cfg(debug_assertions)]
#[test]
fn an_empty_journal_behind_what_is_known_is_not_marked() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    for witness in ["the ledger", "the head of this process"] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let (header, length) = Header::read(&bytes).unwrap();
        if witness == "the head of this process" {
            manager
                .control
                .lock_for_tests()
                .execute("DELETE FROM journal_highest", [])
                .unwrap();
        } else {
            manager
                .heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        std::fs::write(&path, &bytes[..length]).unwrap();
        assert!(manager.knows_past(header.id.octets(), 0), "{witness}");
        assert!(!manager.knows_past(header.id.octets(), 1), "{witness}");
        assert!(
            !manager.knows_past([9; 16], 0),
            "{witness}: another journal"
        );
        generation(
            &manager,
            "edit",
            crate::command::tests::replace("zones/example-test/records.zone", &at_two),
            300,
        );
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert!(
            record.journals.is_empty(),
            "{witness}: {:?}",
            record.journals
        );
        assert_eq!(record.unmarked, ["example-test"], "{witness}");
    }
}

/// An append whose publish panicked leaves the head unsettled, and the outcome unwritten. The
/// place of the unsettled head still witnesses the transaction: the journal cut to its header
/// is not marked as empty under records that changed.
#[test]
fn an_unsettled_head_witnesses_an_empty_journal() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
    }));
    assert!(first.is_err());
    let path = journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let (header, length) = Header::read(&bytes).unwrap();
    assert_eq!(
        manager
            .control
            .highest_sequence(header.id.octets())
            .unwrap(),
        None
    );
    std::fs::write(&path, &bytes[..length]).unwrap();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        crate::command::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A first append that fails with an I/O error and writes nothing is no witness: the next
/// generation marks the empty journal at its base, under records that changed too.
#[cfg(debug_assertions)]
#[test]
fn an_append_that_failed_is_no_witness() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    zone_store::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert!(!manager.knows_past(header.id.octets(), 0));
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        crate::command::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.unmarked.is_empty(), "{:?}", record.unmarked);
    let marks = &record.journals[..];
    assert_eq!(marks.len(), 1);
    assert_eq!((marks[0].base.sequence, marks[0].head.sequence), (0, 0));
}

/// A failed append keeps the place the journal held before it as the head, so a transaction
/// whose outcome was not written keeps its witness: the journal cut to its header is not marked
/// as empty under records that changed.
#[cfg(debug_assertions)]
#[test]
fn a_failed_append_keeps_the_witness_before_it() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM journal_highest", [])
        .unwrap();
    zone_store::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    let path = journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let (header, length) = Header::read(&bytes).unwrap();
    assert!(manager.knows_past(header.id.octets(), 0));
    assert!(!manager.knows_past(header.id.octets(), 1));
    std::fs::write(&path, &bytes[..length]).unwrap();
    let at_two = ZONE_RECORDS.replace("( 1 3600", "( 2 3600");
    generation(
        &manager,
        "edit",
        crate::command::tests::replace("zones/example-test/records.zone", &at_two),
        300,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A ledger that cannot be read counts as knowing more, so an empty journal it cannot vouch for
/// takes the rules of a journal with history, and a journal of unknown origin is listed.
#[cfg(debug_assertions)]
#[test]
fn an_empty_journal_is_not_marked_where_the_ledger_cannot_be_read() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute(
            "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
            [],
        )
        .unwrap();
    assert!(manager.knows_past(header.id.octets(), 0));
    // The marks alone: the replay refuses a generation over a ledger that fails.
    generation_of_files(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A ledger that cannot give the chain or the pairs keeps the parent's marks, even where the
/// header of the file names a remake.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_keeps_the_marks() {
    for table in ["journals", "journal_highest"] {
        let (dir, _remake, ledger) = remade(true, |zones, header, _| {
            drop(Journal::create(zones, header).unwrap());
        });
        drop(ledger);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        let parent = running_marks(&manager);
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
            .unwrap();
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "n2", note_at("two"), 300);
        assert_eq!(running_marks(&manager), parent, "{table}");
    }
}

/// A generation made while the journal of a zone that no generation marks is lost keeps the
/// anchor as base and head. The file holds another journal of the zone. An edit of
/// the records of the lost zone lists it instead.
#[cfg(debug_assertions)]
#[test]
fn a_generation_while_a_journal_is_lost_keeps_the_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for edit in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let anchor = crate::generation::JournalMark {
            journal: reading.header.id.octets(),
            sequence: 0,
            checksum: [0; 32],
        };
        std::fs::remove_file(journal(&dir)).unwrap();
        let other = Header {
            id: new_id(),
            ..reading.header.clone()
        };
        drop(Journal::create(&zones, &other).unwrap());
        if edit {
            with_records(&manager, "host IN A 192.0.2.80\n");
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{journals:?}");
            assert_eq!(unmarked, ["example-test"]);
        } else {
            generation(&manager, "n1", note_at("one"), 300);
            let marks = running_marks(&manager);
            assert_eq!((marks.base, marks.head), (anchor, anchor));
        }
    }
}

/// The journal of a zone with an anchor under the parent, which the parent does not mark.
/// A journal damaged after a whole frame does not read, and neither does a header
/// cut short that the ledger records in place, nor a journal that is or is behind a link to
/// nothing. So each keeps the anchor as base and head. A missing journal that a waiting command
/// names is lost, and keeps the anchor too. A missing journal that took no transaction is not
/// lost. Neither is a header cut short that is not in place, so the generation records nothing.
/// The check of a generation refuses one over a journal that is a link to nothing. So the marks
/// of that case come from a generation checked against its files alone.
#[cfg(debug_assertions)]
#[test]
fn a_journal_of_an_anchored_zone_that_does_not_read_keeps_the_anchor() {
    let cases = [
        ("damaged", true),
        ("header cut short", true),
        ("header cut short, not in place", false),
        ("missing", false),
        ("missing, a command waits", true),
        #[cfg(unix)]
        ("behind a link to nothing", true),
        #[cfg(unix)]
        ("a link to nothing", true),
    ];
    for (case, kept) in cases {
        let (dir, manager, _live) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let mut made = Journal::create(&zones, &header).unwrap();
        if case == "damaged" {
            // Two frames, so the damage of the second leaves a whole frame before it.
            for sequence in [1, 2] {
                made.append(&Transaction {
                    kind: Kind::Change,
                    sequence,
                    serial_before: Serial::new(1),
                    serial_after: Serial::new(2),
                    time: 1,
                    command: command_digest(&id("u0")),
                    removed: Vec::new(),
                    added: Vec::new(),
                    noted: Vec::new(),
                })
                .unwrap();
            }
        }
        drop(made);
        if case != "header cut short, not in place" {
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        let anchor = crate::generation::JournalMark {
            journal: header.id.octets(),
            sequence: 0,
            checksum: [0; 32],
        };
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        match case {
            "damaged" => {
                let last = bytes.len() - 40;
                bytes[last] ^= 0xff;
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            "header cut short" | "header cut short, not in place" => {
                std::fs::write(journal(&dir), &bytes[..10]).unwrap();
            }
            "behind a link to nothing" => {
                let directory = zones.join("example-test");
                std::fs::remove_dir_all(&directory).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            "a link to nothing" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), journal(&dir)).unwrap();
            }
            _ => std::fs::remove_file(journal(&dir)).unwrap(),
        }
        if case == "missing, a command waits" {
            manager
                .control
                .record_without_revision(
                    &id("u9"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["example-test"],
                    UnixSeconds::new(290),
                )
                .unwrap();
        }
        // A link at the journal is no place that is read, wherever it points, so the check of
        // the generation stops the zone for its journal, as for a damaged one, and the generation
        // keeps its marks.
        generation(&manager, "n1", note_at("one"), 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(unmarked.is_empty(), "{case}: {unmarked:?}");
        if !kept {
            assert!(journals.is_empty(), "{case}: {journals:?}");
        } else {
            assert_eq!(journals.len(), 1, "{case}: {journals:?}");
            assert_eq!(
                (journals[0].base, journals[0].head),
                (anchor, anchor),
                "{case}"
            );
        }
    }
}

/// A ledger that cannot give the chain lists a zone whose journal is missing and whose
/// directory is there, because the journal can be one that the ledger knows in place. A zone
/// with no directory never had a journal, and the generation records nothing for it.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_lists_a_zone_with_a_missing_journal() {
    for directory in [true, false] {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        if directory {
            std::fs::create_dir_all(zones.join("example-test")).unwrap();
        }
        manager
            .control
            .lock_for_tests()
            .execute_batch("ALTER TABLE journal_links RENAME TO journal_links_gone")
            .unwrap();
        // The marks alone: the replay refuses a generation over a ledger that fails.
        generation_of_files(&manager, "n1", note_at("one"), 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(journals.is_empty(), "{journals:?}");
        if directory {
            assert_eq!(unmarked, ["example-test"]);
        } else {
            assert!(unmarked.is_empty(), "{unmarked:?}");
        }
    }
}

/// A remake of a marked journal: the marks name the journal before it, so their pairs do not
/// count, and they are no reason for a stop.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_is_not_stopped_by_the_marks_before_it() {
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
}

/// A remade journal that ends short of a sequence that the ledger knows of it is lost.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_short_of_the_ledger_is_lost() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    ledger
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.as_slice()],
        )
        .unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A mark whose pair counts and that the journal does not hold, with the same sequence and
/// another checksum, stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_counting_mark_that_the_journal_does_not_hold_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    let (header, mut reading) = {
        let bytes = std::fs::read(&path).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        (reading.header.clone(), reading)
    };
    let (mut changed, _) = reading.transactions.remove(0);
    changed.time += 1;
    std::fs::remove_file(&path).unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let mut rewritten = Journal::create(&zones, &header).unwrap();
    rewritten.append(&changed).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("marks"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// With a ledger that cannot be read, a missing journal stops only a zone that had one: a
/// zone that the revision marks keeps its stop, and a zone that never had a journal serves
/// its files. A header cut short stays where it is, and stops its zone.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_be_read_stops_only_a_zone_that_had_a_journal() {
    // The ledger loses the table of the journals, as a rename loses it, for each start while the
    // guard stands.
    let break_ledger = |dir: &tempfile::TempDir| {
        state::ControlStore::lose_table_at_for_tests(&dir.path().join("state"), "journals")
    };
    let (dir, manager, _live) = serving();
    drop(manager);
    let _lost = break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let _lost = break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    std::fs::write(journal(&dir), &whole[..20]).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the header stays where it is");
}

/// With no ledger, an unmarked zone whose journal took an answered update and lost its file
/// stops, because the directory of the zone says it had a journal. A zone that a head names
/// stops too. A header cut short of such a zone stays where it is.
#[cfg(debug_assertions)]
#[test]
fn with_no_ledger_a_zone_with_a_journal_directory_stops() {
    // The ledger loses the table of the journals, as a rename loses it, for each start while the
    // guard stands.
    let break_ledger = |dir: &tempfile::TempDir| {
        state::ControlStore::lose_table_at_for_tests(&dir.path().join("state"), "journals")
    };
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let _lost = break_ledger(&dir);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    std::fs::write(journal(&dir), &whole[..20]).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the header stays where it is");

    // The directory gone too, but a head of this process names the zone.
    std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap();
    let head = Head::At {
        place: JournalPlace {
            journal: [1; 16],
            sequence: 1,
        },
        history: [0; 32],
        revision: 1,
        header_base: 0,
    };
    let (_manager, _live, replayed) =
        restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    // Without the head, the zone serves its files and takes no update.
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
}

/// A file whose header base is not the floor that the ledger records does not hold the point
/// that its files start from, and the zone stops.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_does_not_hold_its_floor_stops_the_zone() {
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        let moved = Header {
            base: 3,
            base_checksum: [3; 32],
            ..header.clone()
        };
        drop(Journal::create(zones, &moved).unwrap());
    });
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("does not hold the point"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A missing journal that the revision marks and that is not lost: an empty journal, marked at
/// its base, whose file then goes. The start serves the files, and the next update makes the
/// journal again as a remake of it before its row, and takes the path of today.
#[cfg(debug_assertions)]
#[test]
fn a_missing_marked_journal_that_is_not_lost_is_remade() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    drop(Journal::create(&zones, &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    generation(&manager, "note", note(), 250);
    let marked = manager
        .recorded_generation(Revision::new(2))
        .unwrap()
        .unwrap();
    assert_eq!(marked.journals.len(), 1, "the empty journal is marked");
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("makes it again"));
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    assert!(serves(&live, "a"));
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake {
            from: Some(header.id)
        })
    );
    let remake = reading.header.id.octets();
    assert!(manager.control.journal(remake).unwrap().unwrap().in_place);
    assert_eq!(
        manager.control.replacement(remake).unwrap(),
        Some(state::Replacement::Remake {
            from: Some(header.id.octets())
        })
    );
    assert_eq!(
        manager.control.places_of(&id("u1")).unwrap()[0].journal,
        remake
    );
}

/// An `Unsettled` zone that the reading stops for its journal counts by its name, as the check
/// of a generation reads it. The journal of `other.test` makes `alias` an alias. The files of
/// `example.test` then name it in an MX, so the start stops `other.test`. `example.test` takes
/// an update whose publish panics, and its journal is damaged. An MX of `third.test` at
/// `alias.other.test` is refused, and a generation after it is not.
#[test]
fn an_unsettled_zone_stopped_for_its_journal_counts_by_its_name() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = command_other("o1", update_in(OTHER, &alias, b"\x05alias"));
    manager
        .zones()
        .submit_update(alias, UnixSeconds::new(200))
        .unwrap();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/third-test/{name}")),
        content: content.into(),
    };
    let records = format!("{ZONE_RECORDS}mx IN MX 10 alias.other.test.\n");
    let third_records = "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (1 3600 600 \
                         604800 300)\n@ IN NS ns.third.test.\nns IN A 192.0.2.3\n";
    let batch = vec![
        crate::command::tests::replace("zones/example-test/records.zone", &records),
        files("zone.toml", &meta("third.test")),
        files("records.zone", third_records),
    ];
    generation_of_files(&manager, "edit", Payload::Batch(batch), 300);
    drop(manager);
    let live = Arc::new(Live::starting());
    let (armed, hook) = armed_hook();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_zones_commit(hook);
    manager.recover(UnixSeconds::new(190)).unwrap();
    let replayed = replay_start(&manager, &live);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    unsettle(&manager, &armed, command("e1", add("a", 1)));
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
    mx.extend_from_slice(b"\x05alias");
    mx.extend_from_slice(OTHER);
    let third = Command {
        origin: ChangeOrigin::DynamicUpdate {
            zone: "third-test".into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("third-test").unwrap(),
            update: update_in(b"\x05third\x04test\x00", &mx, b"\x02mx"),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
        ..command("t1", add("a", 1))
    };
    let error = manager
        .zones()
        .submit_update(third, UnixSeconds::new(400))
        .expect_err("an MX at an alias");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    generation(&manager, "note", note(), 500);
}

/// Damage inside the frames that the marks of the revision name is reported as damage, not
/// as a journal that does not hold its marks.
#[test]
fn damage_inside_the_marks_is_reported_as_damage() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

/// A listed journal that the ledger knows to be short of an answered update stops the zone: the
/// files can lack that update, whatever the listing says.
#[test]
fn a_listed_journal_short_of_the_ledger_stops_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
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
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("ends short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(matches!(stop_of(&live), Some(Some(_))));
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing is cut");
}

/// A journal that the ledger does not place is still stopped where the ledger knows a
/// transaction past its end: the files are known to be behind it.
#[cfg(debug_assertions)]
#[test]
fn an_unplaced_journal_short_of_the_ledger_stops_the_zone() {
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("past its end"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A ledger that cannot say whether an unmarked journal was made under the running revision
/// stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_be_read_stops_an_unplaced_journal() {
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
                [],
            )
            .unwrap();
    });
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cannot say whether"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A witness past the end of a journal stops its zone, on the listed path and on the path of
/// the ledger alike. The witness is a head of this process, the ledger where it knows a
/// sequence past the end, or a ledger that cannot be read. Five cases. A listed journal with a
/// head past its end. A listed journal whose ledger cannot be read. A journal that the ledger
/// does not place, with a ledger that cannot be read. That journal with a head past its end. A
/// journal lost when the next revision was made, which kept its anchor, and back cut short of
/// what the ledger knows. The reason names "unmarked" on the listed path alone, so each case
/// holds the path too.
#[cfg(debug_assertions)]
#[test]
fn a_witness_past_the_end_stops_a_journal_at_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let place_of = |dir: &tempfile::TempDir, sequence: u64| {
        let (_, reading) = Journal::open(
            &dir.path().join("state").join(crate::ZONES_DIR),
            &example_test(),
        )
        .unwrap();
        JournalPlace {
            journal: reading.header.id.octets(),
            sequence,
        }
    };
    let stopped_for = |replayed: &Replayed, words: &str| {
        assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
        assert_eq!(replayed.stopped.len(), 1);
        assert!(
            replayed.stopped[0].1.contains(words),
            "{}",
            replayed.stopped[0].1
        );
    };

    // Listed, with a head past the end.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let known = place_of(&dir, 5);
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    stopped_for(&replayed, "ends short");
    assert!(replayed.stopped[0].1.contains("unmarked"));
    drop(manager);

    // Listed, with a ledger that cannot be read.
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                [],
            )
            .unwrap();
    });
    stopped_for(&replayed, "cannot say where the journal ends");
    assert!(replayed.stopped[0].1.contains("unmarked"));

    // Not placed by the ledger, and the ledger cannot say where the journal ends.
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager
            .control
            .lock_for_tests()
            .execute(
                "ALTER TABLE journal_highest RENAME TO journal_highest_gone",
                [],
            )
            .unwrap();
    });
    stopped_for(&replayed, "cannot say where the journal ends");
    assert!(!replayed.stopped[0].1.contains("unmarked"));

    // Not placed by the ledger, with a head past the end.
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let known = place_of(&dir, 5);
    let (_manager, _live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    stopped_for(&replayed, "past its end");
    assert!(!replayed.stopped[0].1.contains("unmarked"));

    // Lost when the next revision was made, which kept the anchor, and back short of what the
    // ledger knows.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    let path = journal(&dir);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(&manager, "note", note(), 250);
    std::fs::rename(&aside, &path).unwrap();
    drop(manager);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 5);
    std::fs::write(&path, &bytes).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    stopped_for(&replayed, "is lost");
    assert!(!replayed.stopped[0].1.contains("unmarked"));
}

/// A head of an earlier revision is named at its files unless the record of the revision marks
/// the zone at the place of that head as both base and head, and does not list it. Each case
/// changes one part of the record of a checkpoint and the generation after it.
#[test]
fn only_marks_at_the_head_unlisted_leave_an_earlier_head_unnamed() {
    let (_dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                ChangeOrigin::Filesystem,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    generation(&manager, "note", note(), 250);
    let snapshot = live.snapshot();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let named = |record: &crate::ConfigGeneration| {
        manager
            .states_of(&snapshot, &[], &marked_at_head(record))
            .into_iter()
            .any(|(id, state, _)| id == example_test() && state == ZoneState::AtFiles)
    };
    fn marks(record: &mut crate::ConfigGeneration) -> &mut crate::generation::ZoneMarks {
        record
            .journals
            .iter_mut()
            .find(|marks| marks.zone == "example-test")
            .unwrap()
    }
    assert!(
        !named(&record),
        "the marks of the checkpoint are at the head"
    );
    // Base and head at one place, another sequence than the head's.
    let mut elsewhere = record.clone();
    let at = marks(&mut elsewhere);
    at.head.sequence += 1;
    at.base = at.head;
    assert!(named(&elsewhere), "marks at another sequence");
    // Base and head at one place, in another journal than the head's.
    let mut other_journal = record.clone();
    let at = marks(&mut other_journal);
    at.head.journal = [0xff; 16];
    at.base = at.head;
    assert!(named(&other_journal), "marks in another journal");
    // The head at the place of the head, and a base before it.
    let mut apart = record.clone();
    marks(&mut apart).base.sequence = 0;
    assert!(named(&apart), "a base before the head");
    // The marks at the head, and the zone listed as unmarked.
    let mut listed = record.clone();
    listed.unmarked.push("example-test".into());
    assert!(named(&listed), "a listed zone");
}

/// A damaged frame that the ledger does not know is reported as damage, and the journal stays
/// as it was.
#[cfg(debug_assertions)]
#[test]
fn damage_the_ledger_does_not_know_is_reported_as_damage() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut open, reading) = Journal::open_reading(&zones_dir, &example_test()).unwrap();
    let mut second = reading.transactions[0].0.clone();
    second.sequence = 2;
    open.append(&second).unwrap();
    drop(open);
    let path = journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

/// A head of this process is a witness of where the journal ends, as the ledger is: a head past
/// the end of the journal stops the zone. The zone takes no head from the replay, so its head
/// is never moved back, and a head `At` becomes `Unsettled` at its place, so the next update is
/// refused.
#[test]
fn a_head_past_the_end_of_the_journal_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &example_test(),
    )
    .unwrap();
    let place = JournalPlace {
        journal: reading.header.id.octets(),
        sequence: 5,
    };
    let heads = [
        Head::Unsettled { known: place },
        Head::At {
            place,
            history: [0; 32],
            revision: 1,
            header_base: 0,
        },
    ];
    for head in heads {
        let (manager, live, replayed) =
            restarted_with(&dir, |manager| manager.set_head(&example_test(), head));
        assert_eq!(replayed.stopped.len(), 1, "{head:?}");
        assert!(
            replayed.stopped[0].1.contains("does not reach sequence"),
            "{}",
            replayed.stopped[0].1
        );
        assert!(!serves(&live, "a"));
        assert!(
            matches!(
                manager.head(&example_test()),
                Some(Head::Unsettled { known }) if known == place
            ),
            "{head:?}"
        );
    }
}

/// A journal that the marks name at its header, written to by an update and then missing after
/// a restart, is lost: the marks name it, whatever the ledger holds.
#[cfg(debug_assertions)]
#[test]
fn a_missing_journal_written_after_its_marks_is_lost() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.journals[0].head.sequence, 0, "marked at its header");
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("the marks name the journal");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(!journal(&dir).exists());
    // The start reads the highest sequence of the journal, which has no row of its own, and
    // so reads it as lost too.
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{:?}",
        replayed.stopped
    );
}

/// After a restart with no generation since the journal was written, no revision marks it,
/// and the file holds none of its transactions, so the zone served lacks them.
#[cfg(debug_assertions)]
#[test]
fn a_journal_no_revision_marks_is_not_held_by_the_file() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("the file lacks transaction 1");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// An update whose outcome the ledger does not take is applied, served and answered NOERROR,
/// because the ledger takes its place alone, as the highest sequence of the journal. Once the
/// ledger takes rows again, a second update of the zone applies at the next place, and the next
/// start finishes both rows with their places.
#[cfg(debug_assertions)]
#[test]
fn an_update_whose_outcome_the_ledger_refuses_is_witnessed_by_its_place() {
    let (dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    let outcome = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(serves(&live, "a"));
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the update set a head");
    };
    let highest = manager.control.highest_sequence(place.journal).unwrap();
    assert_eq!(highest, Some(place.sequence));
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    let outcome = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let next = JournalPlace {
        journal: place.journal,
        sequence: place.sequence + 1,
    };
    assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [next]);
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    for name in ["u1", "u2"] {
        let row = manager.control.get(&id(name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated, "{name}");
    }
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
    assert!(serves(&live, "a") && serves(&live, "b"));
}

/// The witness keeps an answered update from a cut as a torn append. The ledger takes the place
/// of the update alone, and then the frame of the update ends short on the disk, as a power cut
/// can leave it. The next start stops the zone, because the journal is lost, rather than cut
/// the frame and serve the files.
#[cfg(debug_assertions)]
#[test]
fn a_short_frame_of_a_witnessed_update_stops_the_zone() {
    let (dir, manager, _live) = serving();
    refuse_inserts(&manager, "journal_places");
    let outcome = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..bytes.len() - 10]).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("lost"),
        "{:?}",
        replayed.stopped
    );
    assert!(!serves(&live, "a"));
}

/// An update whose outcome and witness the ledger both refuse answers SERVFAIL, though it is on
/// the disk and served: nothing records that an answer depended on it.
#[cfg(debug_assertions)]
#[test]
fn an_update_with_no_witness_answers_servfail() {
    let (_dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    refuse_inserts(&manager, "journal_highest");
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("no witness");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(serves(&live, "a"));
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
}

/// A journal that a revision marks at its header alone, with nothing known past it, is not
/// lost when it is missing, so the next update makes it again as a remake.
#[cfg(debug_assertions)]
#[test]
fn a_missing_empty_journal_that_the_marks_name_is_remade() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    std::fs::remove_file(journal(&dir)).unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake {
            from: Some(header.id)
        })
    );
}

/// The head of a zone says nothing once a generation deleted the zone and made it again: the
/// zone made again takes its first update in this process as after a restart.
#[cfg(debug_assertions)]
#[test]
fn a_zone_made_again_is_not_held_by_the_head_of_the_zone_before() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    generation(
        &manager,
        "delete-zone",
        Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
        250,
    );
    std::fs::remove_file(journal(&dir)).unwrap();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "make-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        260,
    );
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
            .unwrap(),
        UpdateDone::Applied
    );
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// A header whose base checksum changed under the first frame is another journal. Both the
/// head of the marks and the digest of the head of this process refuse it, so this test holds
/// the two together. `a_journal_cut_below_the_head_of_its_marks_is_refused` holds the marks
/// alone.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_lost_the_mark_of_its_revision_is_refused() {
    let (dir, manager, _live) = serving();
    let header = |checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: zone::journal::JournalId::new([5; 16]),
        base: 0,
        base_checksum: checksum,
        replacement: None,
    };
    Journal::create(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &header([1; 32]),
    )
    .unwrap();
    generation(&manager, "note", note(), 150);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut rewritten = Vec::new();
    header([2; 32]).write(&mut rewritten);
    rewritten.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(&dir), &rewritten).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("the mark of the revision is gone");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 1);
}

/// A header cut short in a zone that the running generation neither marks nor lists is treated
/// as holding no transaction, even where the file was a whole journal with a transaction before
/// the cut: the scan is complete, and a command that no journal holds is discarded.
#[cfg(debug_assertions)]
#[test]
fn a_short_header_in_an_unmarked_zone_holds_nothing() {
    let (dir, manager) = crate::command::tests::manager();
    journal_naming(&dir, "someone-else");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes[..10]).unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert!(scan.complete_for(&[]));
    manager
        .control
        .record_without_revision(
            &id("u1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(100),
        )
        .unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.discarded, [id("u1")]);
}

/// A zone with no anchor whose file base is below the base that the ledger records breaks the
/// rule of the header base, as a zone with one does: the start stops it, where it would serve
/// its files, and the recovery leaves a command that waits for it. The journal was made under
/// the revision before the running one, so the zone has no anchor.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_no_anchor_keeps_the_rule_of_the_base() {
    let frame = |sequence: u64, name: &str| Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(u32::try_from(sequence).unwrap()),
        serial_after: Serial::new(u32::try_from(sequence + 1).unwrap()),
        time: 160,
        command: command_digest(&id(name)),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    };
    let broken = || {
        let (dir, manager, _live) = serving();
        let made_under = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 150);
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let journal_id = header.id.octets();
        manager
            .control
            .record_journal(journal_id, "example-test", 0, [0; 32], made_under)
            .unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let mut file = Journal::create(&zones, &header).unwrap();
        manager.control.record_in_place(journal_id).unwrap();
        file.append(&frame(1, "nobody")).unwrap();
        drop(file);
        let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
        let checksum = zone::journal::read(&bytes).unwrap().transactions[0].1;
        manager
            .control
            .record_pruned_base(journal_id, 1, checksum)
            .unwrap();
        drop(manager);
        dir
    };
    let dir = broken();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("is below the base 1"),
        "{}",
        replayed.stopped[0].1
    );
    let dir = broken();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(
            &id("u3"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&frame(2, "u3")).unwrap();
    drop(file);
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u3")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A file that a prune raised, with a frame past it that does not replay, stops the zone, and
/// the ledger keeps its base: the start takes the base of a file only for a zone that it runs.
/// Review found the base taken before the checks that stop the zone.
#[test]
fn a_zone_that_stops_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    // A change whose serial does not follow the zone, so its replay is refused.
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(90),
        serial_after: Serial::new(91),
        time: 400,
        command: command_digest(&id("nobody")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(file);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
}

/// A head At on another journal than the one of the plan gives the copy no end to reach: the
/// plans leave the zone as unsettled, and no copy begins.
#[cfg(debug_assertions)]
#[test]
fn a_head_on_another_journal_leaves_the_zone_unsettled() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let Some(Head::At {
        place,
        history,
        revision,
        header_base,
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    let elsewhere = state::JournalPlace {
        journal: [9; 16],
        ..place
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place: elsewhere,
            history,
            revision,
            header_base,
        },
    );
    assert!(manager.prune_leaves_for_tests(&example_test()));
    let made = || zone_store::journal::rewrite::MADE.with(std::cell::Cell::get);
    let before = made();
    assert_eq!(prune_now(&manager), None);
    assert_eq!(made(), before);
    assert!(!copy_of(&dir).exists());
}

/// The octets of the journal at `path` with a whole frame more after its last one, which no
/// writer of this process wrote.
fn appended_journal(path: &std::path::Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (last, _) = reading.transactions.last().unwrap();
    let mut next = last.clone();
    next.sequence += 1;
    next.write(&mut bytes).unwrap();
    bytes
}

/// A generation takes the head of a zone only where the journal holds what this process wrote.
/// After a prune, frame 6 written again with a valid checksum and the same length, so that it
/// adds `f.example.test` at 192.0.2.7, passes the check after the rename, written in place or
/// swapped in under the name, and so does a whole frame 7 appended. The next update reads the
/// journal whole and refuses it as lost. The next generation stops the zone, rather than serve
/// the file under a new head, and the head goes unsettled. A file with the same octets swapped
/// in, and no change at all, let the generation take its head. Review found the octets of
/// another writer served so, and no test of a longer file.
#[test]
fn a_generation_stops_a_zone_whose_journal_differs_from_its_head() {
    let history = "the journal differs from what this process wrote: the file holds another \
                   history up to transaction 6";
    let longer = "the journal differs from what this process wrote: the file ends at \
                  transaction 7, and this process wrote it up to transaction 6";
    for case in ["nothing", "same octets", "in place", "swapped", "appended"] {
        let (dir, manager, live, _journal) = due_for_a_prune();
        assert!(
            matches!(
                prune_now(&manager),
                Some(crate::command::Pruned::Done { base: 5, .. })
            ),
            "{case}"
        );
        let Some(Head::At {
            place, revision, ..
        }) = manager.head(&example_test())
        else {
            panic!("{case}: a head");
        };
        let path = journal(&dir);
        let differs = match case {
            "nothing" => None,
            "same octets" => {
                swap_in(&path, &std::fs::read(&path).unwrap());
                None
            }
            "in place" => {
                std::fs::write(&path, rewritten_journal(&path)).unwrap();
                Some(history)
            }
            "swapped" => {
                swap_in(&path, &rewritten_journal(&path));
                Some(history)
            }
            _ => {
                std::fs::write(&path, appended_journal(&path)).unwrap();
                Some(longer)
            }
        };
        if differs.is_some() {
            let refused = manager
                .zones()
                .submit_update(command("u7", add("g", 7)), UnixSeconds::new(500))
                .unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("is lost or differs from what is known of it"),
                "{case}: {refused}"
            );
        }
        generation(
            &manager,
            "after",
            crate::command::tests::replace("notes/a.md", "after\n"),
            510,
        );
        assert!(!holds_seven(&live), "{case}");
        let Some(expected) = differs else {
            assert_eq!(stop_of(&live), Some(None), "{case}");
            assert!(serves(&live, "f"), "{case}");
            let Some(Head::At {
                place: now,
                revision: later,
                ..
            }) = manager.head(&example_test())
            else {
                panic!("{case}: a head");
            };
            assert_eq!(now, place, "{case}");
            assert!(later > revision, "{case}");
            continue;
        };
        let Some(Some(reason)) = stop_of(&live) else {
            panic!("{case}: a stop");
        };
        assert_eq!(reason, expected, "{case}");
        assert_eq!(
            manager.head(&example_test()),
            Some(Head::Unsettled { known: place }),
            "{case}"
        );
        let refused = manager
            .zones()
            .submit_update(command("u8", add("h", 8)), UnixSeconds::new(520))
            .unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("is stopped, and takes no update in this process"),
            "{case}: {refused}"
        );
    }
}

/// A start refuses a ledger whose schema is damaged, here a table renamed away. The open of the
/// ledger holds its schema to the reference of this build and finds the table missing, so the
/// start stops no zone on it and makes nothing again. Today the refusal is the error of the
/// store, unreadable in the part control. Once the ledger is a part of the state file, the start
/// maps that refusal to `PartDamaged` of the part `control`. Break: skip the check of the schema
/// at the open, and the start goes on.
#[cfg(debug_assertions)]
#[test]
fn a_start_refuses_a_ledger_whose_schema_is_damaged() {
    let (dir, manager, _live) = serving();
    drop(manager);
    state::ControlStore::open(&dir.path().join("state"))
        .unwrap()
        .lock_for_tests()
        .execute("ALTER TABLE journals RENAME TO journals_gone", [])
        .unwrap();
    let Err(refused) = crate::command::ConfigManager::open(&crate::command::tests::roots_of(&dir))
    else {
        panic!("a start on a ledger whose schema is damaged");
    };
    assert!(
        matches!(
            &refused,
            crate::command::CommandError::Storage(state::StoreError::Unreadable {
                table: "sqlite_master",
                id,
                ..
            }) if id == "of the part control"
        ),
        "{refused:?}"
    );
}
