//! The first journal of a zone: how it is made and recorded in place, and a crash at each step.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A zone whose generation marks a journal that is missing is a lost journal. The update
/// refuses rather than start the journal over at zero.
#[test]
fn a_lost_journal_is_not_started_over() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), 200)
        .unwrap();
    // A generation after the first update marks the journal.
    manager
        .submit(
            crate::command::tests::command(
                "note",
                Payload::CreateFile {
                    path: std::path::PathBuf::from("notes/a.md"),
                    content: "x\n".into(),
                },
            ),
            300,
        )
        .unwrap();
    let journal = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test")
        .join(FILE);
    std::fs::remove_file(&journal).unwrap();
    let error = manager
        .zones()
        .submit_update(
            command(
                "u2",
                update(
                    &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 10],
                    b"\x04more",
                ),
            ),
            400,
        )
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal.exists());
}

/// The ledger records a new journal after its file is written, so a write that fails
/// records nothing and makes nothing.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_journal_whose_write_fails_records_nothing() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    // The state root takes no new entry, so `zones/` cannot be made. Reading finds no journal.
    // `Journal::create` sets the mode of a directory that it finds, so a `zones/` that is
    // there would be opened up again.
    let _ = std::fs::remove_dir_all(&zones);
    let state = dir.path().join("state");
    let mode = |mode| std::os::unix::fs::PermissionsExt::from_mode(mode);
    std::fs::set_permissions(&state, mode(0o555)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::create_dir(&zones).is_ok() {
        std::fs::remove_dir(&zones).unwrap();
        std::fs::set_permissions(&state, mode(0o755)).unwrap();
        return;
    }
    let result = manager
        .zones()
        .submit_update(command("u1", add_host()), 200);
    std::fs::set_permissions(&state, mode(0o755)).unwrap();
    let error = result.expect_err("the journal cannot be made");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");

    let rows: Vec<([u8; 16], Option<String>, bool)> = {
        let connection = manager.control.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT journal, zone, in_place FROM journals")
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                    row.get(1)?,
                    row.get(2)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(rows.is_empty(), "{rows:?}");
    assert!(!zones.exists(), "nothing was made");
}

/// A journal that the ledger cannot record in place takes no append. Its file stays in place,
/// and the next update records it in place and appends to it, after a restart or not.
#[cfg(debug_assertions)]
#[test]
fn a_journal_not_recorded_in_place_is_recorded_before_its_append() {
    let (dir, manager, _live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute_batch(
            "CREATE TRIGGER no_place BEFORE UPDATE ON journals
             BEGIN SELECT RAISE(ABORT, 'no place'); END;",
        )
        .unwrap();
    let error = manager
        .zones()
        .submit_update(command("u1", add_host()), 200)
        .expect_err("the journal is not recorded in place");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(journal(&dir).exists(), "the file stays in place");
    let (header, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert!(
        !manager
            .control
            .journal(header.id.octets())
            .unwrap()
            .unwrap()
            .in_place
    );
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_place")
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    manager
        .zones()
        .submit_update(command("u2", add("a", 1)), 210)
        .unwrap();
    let places = manager.control.places_of(&id("u2")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].journal, header.id.octets());
    let row = manager.control.journal(places[0].journal).unwrap().unwrap();
    assert!(row.in_place, "the journal that took the append is in place");
}

/// A crash after each step of the order of a new journal leaves what the next writer finishes,
/// with a restart before it or not. After step 1 the ledger does not record the journal in
/// `updates.jnl.new`, so it moves to `updates.jnl.replaced`, and the update makes a journal of
/// its own. After step 2 the update finishes the journal and appends to it, and after step 4 it
/// records the journal in place and appends to it. A new journal that is not the current one,
/// beside a journal in place, moves aside too.
#[test]
fn a_crash_after_each_step_of_a_new_journal_is_finished() {
    for (step, restart) in [
        (1, false),
        (2, false),
        (4, false),
        (1, true),
        (2, true),
        (4, true),
    ] {
        let (dir, manager, live) = serving();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let revision = manager.generations.current().unwrap().unwrap();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::write_new(&zones, &header).unwrap();
        if step >= 2 {
            manager
                .control
                .record_journal(
                    header.id.octets(),
                    "example-test",
                    0,
                    [0; 32],
                    Revision::new(revision),
                )
                .unwrap();
        }
        if step >= 4 {
            drop(Journal::place(&zones, &example_test()).unwrap());
        }
        let (manager, _live) = if restart {
            drop(manager);
            let (manager, live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "{step}: {:?}",
                replayed.stopped
            );
            (manager, live)
        } else {
            (manager, live)
        };
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let place = manager.control.places_of(&id("u1")).unwrap()[0];
        let directory = zones.join("example-test");
        assert!(!directory.join(format!("{FILE}.new")).exists(), "{step}");
        if step == 1 {
            assert_ne!(place.journal, header.id.octets(), "{step}");
            assert!(
                directory.join(format!("{FILE}.replaced")).exists(),
                "{step}"
            );
        } else {
            assert_eq!(place.journal, header.id.octets(), "{step}");
        }
        let row = manager.control.journal(place.journal).unwrap().unwrap();
        assert!(row.in_place, "{step}");
    }

    // A new journal that the ledger does not hold, beside a journal in place.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let stray = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &stray).unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), 210)
        .unwrap();
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    assert_eq!(
        manager.control.places_of(&id("u2")).unwrap()[0].journal,
        first
    );
    let directory = zones.join("example-test");
    assert!(!directory.join(format!("{FILE}.new")).exists());
    assert!(directory.join(format!("{FILE}.replaced")).exists());
}

/// A new journal left past step 2 under an earlier revision is no current journal after a
/// generation, because it has no anchor under the revision that runs. The update
/// moves it aside and makes a journal of its own, which the next generation marks.
#[test]
fn a_new_journal_of_an_earlier_revision_is_moved_aside() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let revision = manager.generations.current().unwrap().unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    manager
        .control
        .record_journal(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            Revision::new(revision),
        )
        .unwrap();
    generation(&manager, "n1", note_at("one"), 150);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let place = manager.control.places_of(&id("u1")).unwrap()[0];
    assert_ne!(place.journal, header.id.octets());
    let directory = zones.join("example-test");
    assert!(directory.join(format!("{FILE}.replaced")).exists());
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager).head.journal, place.journal);
}

/// The finish of a new journal over a journal in place. A remake that the ledger
/// records as the current journal moves the old file to `updates.jnl.replaced`, and itself into
/// place. A new journal with the id of the journal in place, which the ledger records in place,
/// is not out of place, so it moves aside, and the journal in place keeps its frames. So does a
/// journal that the ledger records with no link, beside the journal in place, marked or not: it
/// is not on the chain, which reads `updates.jnl` as the file. A new journal that cannot be read
/// fails the update.
#[cfg(debug_assertions)]
#[test]
fn the_finish_of_a_new_journal_over_a_journal_in_place() {
    for case in [
        "remake",
        "the same journal",
        "no link",
        "no link, not marked",
        "unreadable",
    ] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        let manager = if case == "no link" {
            generation(&manager, "n1", note_at("one"), 250);
            drop(manager);
            restarted(&dir).0
        } else {
            manager
        };
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let directory = zones.join("example-test");
        let revision = manager.generations.current().unwrap().unwrap();
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let first = reading.header.id;
        match case {
            "remake" => {
                let remake = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: Some(zone::journal::Replacement::Remake { from: Some(first) }),
                };
                manager
                    .control
                    .record_replacement(
                        remake.id.octets(),
                        "example-test",
                        0,
                        [0; 32],
                        Revision::new(revision),
                        state::Replacement::Remake {
                            from: Some(first.octets()),
                        },
                        state::FreezeRead::Unread,
                    )
                    .unwrap();
                Journal::write_new(&zones, &remake).unwrap();
                // The update can be refused after the finish; the files are what count here.
                let _ = manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), 300);
                let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                assert_eq!(placed.header.id, remake.id, "{case}");
                let row = manager
                    .control
                    .journal(remake.id.octets())
                    .unwrap()
                    .unwrap();
                assert!(row.in_place, "{case}");
                let replaced = directory.join(format!("{FILE}.replaced"));
                let (old, _) = Header::read(&std::fs::read(replaced).unwrap()).unwrap();
                assert_eq!(old.id, first, "{case}");
            }
            "the same journal" => {
                Journal::write_new(&zones, &reading.header).unwrap();
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), 300)
                    .unwrap();
                assert_eq!(transactions(&dir).len(), 2, "{case}");
                assert!(
                    directory.join(format!("{FILE}.replaced")).exists(),
                    "{case}"
                );
            }
            "no link" | "no link, not marked" => {
                let stray = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let running = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_journal(
                        stray.id.octets(),
                        "example-test",
                        0,
                        [0; 32],
                        Revision::new(running),
                    )
                    .unwrap();
                Journal::write_new(&zones, &stray).unwrap();
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), 300)
                    .unwrap();
                assert_eq!(transactions(&dir).len(), 2, "{case}");
                let (_, placed) = Journal::open(&zones, &example_test()).unwrap();
                assert_eq!(placed.header.id, first, "{case}");
                assert!(
                    directory.join(format!("{FILE}.replaced")).exists(),
                    "{case}"
                );
            }
            _ => {
                std::fs::create_dir(directory.join(format!("{FILE}.new"))).unwrap();
                let error = manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), 300)
                    .expect_err("the new journal cannot be read");
                assert!(error.to_string().contains("cannot be read"), "{error}");
            }
        }
    }
}

/// A link to nothing in place of the journal of a zone with no journal refuses the update
/// before anything is written: no new journal and no row.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_first_journal_writes_nothing() {
    let (dir, manager, _live) = serving();
    let directory = dir
        .path()
        .join("state")
        .join(crate::zones::DIR)
        .join("example-test");
    std::fs::create_dir_all(&directory).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), directory.join(FILE)).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .expect_err("a link to nothing holds no journal");
    assert!(error.to_string().contains("holds no journal"), "{error}");
    assert!(!directory.join(format!("{FILE}.new")).exists());
    let rows: i64 = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// A torn create, a new journal cut short before the ledger recorded it, is met by a
/// generation, then a start, then an update. The generation records nothing for the zone, the
/// start serves its files, and the update moves the torn file aside and makes a journal of its
/// own.
#[test]
fn a_torn_create_is_moved_aside_by_the_next_update() {
    let (dir, manager, _live) = serving();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    let new = zones.join("example-test").join(format!("{FILE}.new"));
    let bytes = std::fs::read(&new).unwrap();
    std::fs::write(&new, &bytes[..10]).unwrap();
    generation(&manager, "n1", note_at("one"), 150);
    let (journals, unmarked) = running_record(&manager);
    assert!(
        journals.is_empty() && unmarked.is_empty(),
        "{journals:?} {unmarked:?}"
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    let place = manager.control.places_of(&id("u1")).unwrap()[0];
    assert_ne!(place.journal, header.id.octets());
    assert!(!new.exists());
    assert!(
        zones
            .join("example-test")
            .join(format!("{FILE}.replaced"))
            .exists()
    );
}

/// A journal lost right after the first update, before any generation marks it, is not
/// started over at zero.
#[test]
fn a_journal_lost_before_any_generation_is_not_started_over() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 200)
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), 210)
        .expect_err("the journal is lost");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(!journal(&dir).exists());
}

/// A journal whose file is there and that the ledger does not record in place is recorded in
/// place before the append. A row out of place with no file leaves no entry in the health
/// report, and the next update makes a first journal.
#[cfg(debug_assertions)]
#[test]
fn a_journal_not_in_place_is_recorded_before_its_append() {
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
        .record_journal(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            Revision::new(revision),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    let row = manager
        .control
        .journal(header.id.octets())
        .unwrap()
        .unwrap();
    assert!(row.in_place, "recorded in place before the append");
    assert!(serves(&live, "a"));
    drop(manager);

    // The same row out of place, with no file.
    let (dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(
            header.id.octets(),
            "example-test",
            0,
            [0; 32],
            Revision::new(revision),
        )
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && replayed.at_files.is_empty());
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), 300)
        .unwrap();
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    assert_ne!(first, header.id.octets(), "a first journal of its own");
}

/// An update that `bound` refuses records nothing in place: a remake not in place, served by
/// the start, whose file then holds another checksum at its floor, is refused, and its row
/// stays out of place.
#[cfg(debug_assertions)]
#[test]
fn a_refused_update_records_nothing_in_place() {
    let (dir, remake, ledger) = remade(false, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, _) = Header::read(&bytes).unwrap();
    header.base_checksum = [1; 32];
    std::fs::remove_file(journal(&dir)).unwrap();
    let zones = dir.path().join("state").join(crate::zones::DIR);
    drop(Journal::create(&zones, &header).unwrap());
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), 300)
        .expect_err("another floor");
    assert!(error.to_string().contains("does not hold"), "{error}");
    assert!(!ledger.journal(remake).unwrap().unwrap().in_place);
}

/// A journal lost and then followed by a generation that does not mark it is still lost in
/// this process, which wrote it: the head goes only with the zone.
#[test]
fn a_journal_lost_before_an_unrelated_generation_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        note_of(&manager, files_alone);
        let error = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), 300)
            .expect_err("this process wrote the journal");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
            "{error}"
        );
        assert!(!journal(&dir).exists(), "no journal was made");
    }
}
