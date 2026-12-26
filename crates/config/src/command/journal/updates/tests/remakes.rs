//! The remake of a journal through the applier, and how a start counts it.

use super::*;

/// A listed zone that a remake anchored replays its journal from the remake, so a hand edit
/// after an update of it is refused like that of any dynamic zone. With the policy gone, the
/// edit waits for the checkpoint, and passes after it.
#[test]
fn a_listed_zone_that_a_remake_anchored_takes_no_hand_edit_past_its_updates() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            with_records(&manager, "host IN A 192.0.2.80\n");
        });
    });
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(600))
        .unwrap();
    assert_eq!(running_record(&manager).1, ["example-test"]);
    let edit = |name: &str| {
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}{name} IN A 192.0.2.87\n"),
        )
    };
    let text = refused_edit(&manager, "anchored", edit("anchored"));
    assert!(
        text.contains("freeze the zone first: tadoru zone freeze example-test"),
        "{text}"
    );
    generation(
        &manager,
        "static",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        610,
    );
    let text = refused_edit(&manager, "early", edit("early"));
    assert!(text.contains("five minutes"), "{text}");
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(620),
        )
        .unwrap();
    generation(&manager, "late", edit("late"), 630);
}

/// A journal put in place of the journal of a thaw that waits, which the ledger does not link,
/// keeps the wait: no start appends the thaw to it. A remake of the zone makes a journal that
/// the ledger records, and it takes the frozen journal, because the running generation thaws
/// the zone: the wait ends, and a change of the configuration goes through.
#[test]
fn a_remake_of_a_swapped_journal_ends_the_wait() {
    let (dir, _frozen) = thaw_not_appended();
    crate::command::zone_files::thaw::replace_journal_for_a_test(&journal(&dir));
    let (manager, live, recovered) = started(&dir);
    assert!(recovered.thawed.is_empty());
    assert!(example_served(&live).stopped().is_some());
    let error = manager
        .submit(
            crate::command::tests::command("later", note()),
            UnixSeconds::new(500),
        )
        .expect_err("a swap alone keeps the wait");
    assert!(error.to_string().contains("waits for the start"), "{error}");
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.stopped().decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(550),
    };
    manager.stopped().make_remake(remake, &command).unwrap();
    assert_eq!(manager.zones().waiting_thaw().unwrap(), None);
    manager
        .submit(
            crate::command::tests::command("later", note()),
            UnixSeconds::new(600),
        )
        .expect("the remake ends the wait");
}

/// A remake of a journal that ends in another freeze than the one that the waiting thaw
/// follows is refused: it would drop a freeze that no thaw follows.
#[test]
fn a_remake_of_a_journal_that_ends_in_another_freeze_is_refused() {
    let (dir, frozen) = thaw_not_appended();
    rewrite_journal(&dir, [0x55; 16], None, Some(frozen.serial.plus(3).value()));
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let error = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("another freeze takes no remake");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
}

/// A zone whose journal the ledger does not say was made while the revision was served takes no
/// update, so the refusal of its freeze names the remake, which makes the journal again, and
/// not the record route. The way out works: the remake, then the freeze. Break: name the update
/// for every reason that is not a listed zone, as before.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_of_a_journal_not_made_while_served_names_the_remake() {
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
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files[0].1.contains("made while"), "control");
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
        refused.contains("`tadoru zone journal remake example-test` makes its journal again"),
        "{refused}"
    );
    assert!(!refused.contains("/records"), "{refused}");
    assert!(
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
            .is_err(),
        "control: the zone takes no update"
    );
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.stopped().decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let remade = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(320),
    };
    manager.stopped().make_remake(remake, &remade).unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(matches!(
        manager.zones().freeze(
            &example_test(),
            id("freeze-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(330)
        ),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A zone that the revision lists as unmarked, whose journal is then missing, has no anchor, so
/// no update makes the journal again, and the checkpoint refuses a zone with no journal: the
/// refusal of its freeze names the remake and not the checkpoint. The way out works: the
/// remake, then the freeze. Break: name the checkpoint for every listed zone, as before.
#[test]
fn a_freeze_of_a_listed_zone_whose_journal_is_missing_names_the_remake() {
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
    assert_eq!(running_record(&manager).1, ["example-test"], "listed");
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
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
        refused.contains("the journal is missing, and the revision lists the zone as unmarked"),
        "{refused}"
    );
    assert!(
        refused.contains("`tadoru zone journal remake example-test` makes its journal again"),
        "{refused}"
    );
    assert!(!refused.contains("zone checkpoint"), "{refused}");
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
        .expect_err("control: a checkpoint refuses a zone with no journal")
        .to_string();
    assert!(checkpoint.contains("has no journal"), "{checkpoint}");
    drop(manager);

    let manager = stopped(&dir);
    let RemakeDecision::Remake(remake) = manager.stopped().decide_remake(&example_test()).unwrap()
    else {
        panic!("a remake is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let remade = state::JournalCommand {
        id: &id("remake-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(310),
    };
    manager.stopped().make_remake(remake, &remade).unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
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

/// A remake that ends short of a sequence that the ledger knows of it is lost, so the
/// generation keeps the parent's marks. Only the ledger's pair is past the end here.
#[cfg(debug_assertions)]
#[test]
fn a_remake_short_of_the_ledger_keeps_the_marks() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    drop(ledger);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let parent = running_marks(&manager);
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.as_slice()],
        )
        .unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
}

/// A remake of a marked zone moves the marks to the remake through two generations and a
/// restart. The first generation after the remake moves the base to the floor, the
/// header base of the remake, and the second keeps it there. The restart stops nothing.
#[cfg(debug_assertions)]
#[test]
fn a_remake_of_a_marked_zone_moves_the_marks() {
    let (dir, remake, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let floor = crate::generation::JournalMark {
        journal: remake,
        sequence: 0,
        checksum: [0; 32],
    };
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager).base, floor);
    assert_eq!(running_marks(&manager).head, floor);
    generation(&manager, "n3", note_at("three"), 310);
    assert_eq!(running_marks(&manager).base, floor);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert_eq!(running_marks(&manager).base, floor);
}

/// A remake whose file does not hold its floor keeps the parent's marks: the ledger records the
/// remake at base 5, and its header says 0. The rule of the two bases stops the zone before the
/// check of the floor does.
#[cfg(debug_assertions)]
#[test]
fn a_remake_that_does_not_hold_its_floor_keeps_the_marks() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let hex: String = remake.iter().map(|octet| format!("{octet:02x}")).collect();
    ledger
        .lock_for_tests()
        .execute_batch(&format!(
            "UPDATE journals SET base = 5 WHERE journal = x'{hex}'"
        ))
        .unwrap();
    drop(ledger);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let reason = &replayed.stopped[0].1;
    assert!(
        reason.contains("is below the base 5 that the ledger records"),
        "{reason}"
    );
    let parent = running_marks(&manager);
    assert_ne!(parent.base.journal, remake);
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
}

/// A lost journal keeps the anchor, not the floor. The journal of the anchor was
/// remade under the parent, so the floor is the header base of the remake, and the ledger knows
/// sequence 3 of the remake past its end.
#[cfg(debug_assertions)]
#[test]
fn a_lost_remake_keeps_the_anchor_not_the_floor() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
    let first = reading.header.id;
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
            revision,
            state::Replacement::Remake {
                from: Some(first.octets()),
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    drop(Journal::create(&zones, &remake).unwrap());
    manager.control.record_in_place(remake.id.octets()).unwrap();
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 3)",
            [remake.id.octets().as_slice()],
        )
        .unwrap();
    generation(&manager, "n1", note_at("one"), 300);
    let marks = running_marks(&manager);
    let anchor = crate::generation::JournalMark {
        journal: first.octets(),
        sequence: 0,
        checksum: [0; 32],
    };
    assert_eq!((marks.base, marks.head), (anchor, anchor));
}

/// A remake of a zone that the parent lists, made under that parent, takes the first marking
/// from its floor, the header base of the remake. An edit of the records lists the
/// zone again, because the remake holds a transaction past its floor. A remake that is missing
/// and not lost bound the zone again, and its files hold every known transaction, so the
/// generation records nothing for the zone.
#[cfg(debug_assertions)]
#[test]
fn a_remake_of_a_listed_zone_is_marked_from_its_floor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for case in ["marked", "edited", "missing"] {
        let edit = case == "edited";
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        assert_eq!(running_record(&manager).1, ["example-test"]);
        let revision = manager.generations.current().unwrap().unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let first = reading.header.id;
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
                revision,
                state::Replacement::Remake {
                    from: Some(first.octets()),
                },
                state::FreezeRead::Unread,
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut made = Journal::create(&zones, &remake).unwrap();
        let checksum = made.append(&reading.transactions[0].0).unwrap();
        drop(made);
        manager.control.record_in_place(remake.id.octets()).unwrap();
        if case == "missing" {
            // The remake took no update, so nothing that the ledger knows is past its floor.
            std::fs::remove_file(journal(&dir)).unwrap();
            generation(&manager, "n1", note_at("one"), 300);
            let (journals, unmarked) = running_record(&manager);
            assert!(
                journals.is_empty() && unmarked.is_empty(),
                "{journals:?} {unmarked:?}"
            );
            continue;
        }
        if edit {
            generation(
                &manager,
                "records-2",
                crate::command::tests::replace(
                    "zones/example-test/records.zone",
                    &format!("{ZONE_RECORDS}host IN A 192.0.2.81\n"),
                ),
                300,
            );
            let (journals, unmarked) = running_record(&manager);
            assert!(journals.is_empty(), "{journals:?}");
            assert_eq!(unmarked, ["example-test"]);
        } else {
            generation(&manager, "n1", note_at("one"), 300);
            let marks = running_marks(&manager);
            let journal = remake.id.octets();
            assert_eq!(
                (marks.base, marks.head),
                (
                    crate::generation::JournalMark {
                        journal,
                        sequence: 0,
                        checksum: [0; 32],
                    },
                    crate::generation::JournalMark {
                        journal,
                        sequence: 1,
                        checksum,
                    },
                )
            );
        }
    }
}

/// The check before a remake writes nothing, and a remake comes only where each part holds.
/// The setup is a journal in place under the running revision, missing after a
/// restart, and not lost. With no check that fails, the update makes the remake and applies. A
/// head that did not settle, a stopped zone, a `pending.jnl`, and a link to nothing or a file
/// in place of the directory of the zone or of `zones/` make no remake. A remake whose ledger
/// write fails answers SERVFAIL and writes no row of the update, and the next update finishes
/// what it left and applies. A retry of an update that the ledger holds as activated makes no
/// remake, and is answered from the ledger. An update that the policy refuses makes no remake,
/// and neither does one whose sender a generation took out of `query_from`.
#[cfg(debug_assertions)]
#[test]
fn a_remake_comes_only_after_its_check() {
    for case in [
        "remade",
        "unsettled",
        "stopped",
        "fails",
        "retry",
        "pending",
        #[cfg(unix)]
        "a link to nothing",
        #[cfg(unix)]
        "zones a link to nothing",
        "not a directory",
        "refused",
        "outside query_from",
    ] {
        let (dir, manager, _live) = serving();
        // Before the journal is recorded, so its anchor is under the revision that narrows.
        if case == "outside query_from" {
            generation(
                &manager,
                "narrow",
                narrowed_table("[zones]\nquery_from = [\"198.51.100.0/24\"]\n"),
                120,
            );
        }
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
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, _replayed) = restarted(&dir);
        let rows = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                .unwrap()
        };
        let payload = Payload::ZoneUpdate {
            zone: example_test(),
            update: add("a", 1),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        };
        match case {
            "unsettled" => manager.set_head(
                &example_test(),
                Head::Unsettled {
                    known: JournalPlace {
                        journal: header.id.octets(),
                        sequence: 0,
                    },
                },
            ),
            "stopped" => {
                let mut snapshot = (*live.snapshot()).clone();
                let stops = [(example_test(), Arc::from("a test stops it"))];
                snapshot.zones = Arc::new(snapshot.zones.with_stopped(&stops));
                live.publish(snapshot);
            }
            "fails" => manager
                .control
                .lock_for_tests()
                .execute_batch(
                    "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                     BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                )
                .unwrap(),
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            "a link to nothing" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            "zones a link to nothing" => {
                let zones = dir.path().join("state").join(crate::ZONES_DIR);
                std::fs::remove_dir_all(&zones).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones).unwrap();
            }
            "not a directory" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::fs::write(&directory, b"a file").unwrap();
            }
            "retry" => {
                let summary = crate::command::summarize(&payload);
                manager
                    .control
                    .record_without_revision(
                        &id("u1"),
                        &origin(),
                        &tadoru_core::Acting::server(),
                        &summary,
                        &["example-test"],
                        UnixSeconds::new(250),
                    )
                    .unwrap();
                manager
                    .control
                    .set_state(
                        &id("u1"),
                        CommandState::Activated,
                        None,
                        UnixSeconds::new(260),
                    )
                    .unwrap();
            }
            _ => {}
        }
        let sent = match case {
            "refused" => sent_by(command("u1", add("a", 1)), stranger(), Transport::Tcp),
            _ => command("u1", add("a", 1)),
        };
        let result = manager.zones().submit_update(sent, UnixSeconds::new(300));
        let made = journal(&dir).exists();
        match case {
            "remade" => {
                result.unwrap();
                assert!(made, "{case}");
                assert_eq!(rows(&manager), 2, "{case}");
            }
            "fails" => {
                let error = result.expect_err("the remake fails");
                assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
                assert!(manager.control.get(&id("u1")).unwrap().is_none(), "{case}");
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
                // Step 1 left a `.new` that the ledger does not record. The next update moves
                // it aside, makes the remake, and applies.
                let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                assert!(new.exists(), "{case}");
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch("DROP TRIGGER no_remake")
                    .unwrap();
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
                    .unwrap();
                assert!(journal(&dir).exists() && !new.exists(), "{case}");
                assert_eq!(rows(&manager), 2, "{case}");
            }
            "retry" => {
                assert!(matches!(result, Ok(UpdateDone::Repeated)), "{result:?}");
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
            }
            _ => {
                let error = result.expect_err("no remake, so the update is refused");
                assert!(
                    !error.to_string().contains("cannot be made again"),
                    "{case}: no remake was tried: {error}"
                );
                assert!(
                    !error.to_string().contains("a new journal of zone"),
                    "{case}: no new journal was read: {error}"
                );
                assert!(!made, "{case}");
                assert_eq!(rows(&manager), 1, "{case}");
                let new = journal(&dir).with_file_name(format!("{FILE}.new"));
                assert!(!new.exists(), "{case}");
            }
        }
    }
}

/// A check of a remake that reads the journal as lost for a kept command, a remake that fails,
/// and a finish of a `.new` that fails each name the zone at its files with the reason, in
/// place of the reason of the start. The kept command stands for an update of this
/// run whose outcome was not recorded: the start would stop the zone for one of an earlier run.
/// The next update that passes the check ends the entry, or one that `bound` accepts once the
/// file is back. In the case of the failure, the row of that update fails too, so `bound` never
/// accepts the zone, and only the pass of the check ends the entry.
#[cfg(debug_assertions)]
#[test]
fn a_refused_or_failed_remake_is_named_until_an_update_passes_the_check() {
    for case in ["kept command", "file back", "fails", "unfinished"] {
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
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, live, _replayed) = restarted(&dir);
        let states = |manager: &ConfigManager| -> Vec<(ZoneState, String)> {
            manager
                .zones()
                .zone_states(&live.snapshot())
                .into_iter()
                .map(|(_, state, reason)| (state, reason.to_string()))
                .collect()
        };
        let start = states(&manager);
        assert_eq!(start.len(), 1, "{case}: {start:?}");
        assert!(start[0].1.contains("makes it again"), "{case}: {start:?}");
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        match case {
            "kept command" | "file back" => {
                manager
                    .control
                    .record_without_revision(
                        &id("u0"),
                        &origin(),
                        &tadoru_core::Acting::server(),
                        "update",
                        &["example-test"],
                        UnixSeconds::new(250),
                    )
                    .unwrap();
            }
            "fails" => manager
                .control
                .lock_for_tests()
                .execute_batch(
                    "CREATE TRIGGER no_remake BEFORE INSERT ON journal_links
                     BEGIN SELECT RAISE(ABORT, 'no remake'); END;",
                )
                .unwrap(),
            _ => std::fs::create_dir(&new).unwrap(),
        }
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
            .expect_err("no remake is made");
        let named = states(&manager);
        assert_eq!(named.len(), 1, "{case}: {named:?}");
        assert_eq!(named[0].0, ZoneState::AtFiles, "{case}");
        let reason = &named[0].1;
        match case {
            "kept command" | "file back" => {
                assert!(reason.contains("is lost"), "{case}: {reason}");
                assert!(reason.contains("waiting command"), "{case}: {reason}");
            }
            "fails" => {
                assert!(reason.contains("did not finish"), "{case}: {reason}");
                assert!(reason.contains("no remake"), "{case}: {reason}");
            }
            _ => assert!(reason.contains("cannot be finished"), "{case}: {reason}"),
        }
        match case {
            "kept command" => {
                manager
                    .control
                    .set_state(
                        &id("u0"),
                        CommandState::Failed,
                        Some("settled"),
                        UnixSeconds::new(305),
                    )
                    .unwrap();
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
                    .unwrap();
            }
            "file back" => {
                // The check returns while the file is there, and `bound` accepts the zone.
                drop(Journal::create(&zones, &header).unwrap());
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
                    .unwrap();
            }
            "fails" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch(
                        "DROP TRIGGER no_remake;
                         CREATE TRIGGER no_row BEFORE INSERT ON commands
                         BEGIN SELECT RAISE(ABORT, 'no row'); END;",
                    )
                    .unwrap();
                let error = manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
                    .expect_err("the row of the update fails");
                assert!(error.to_string().contains("no row"), "{error}");
                assert!(journal(&dir).exists(), "{case}: the remake is made");
            }
            _ => {
                std::fs::remove_dir(&new).unwrap();
                manager
                    .zones()
                    .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
                    .unwrap();
            }
        }
        assert!(
            states(&manager).is_empty(),
            "{case}: {:?}",
            states(&manager)
        );
    }
}

/// A zone with an anchor takes a remake only where the start stops it for its journal:
/// a lost journal, a missing one whose transaction the ledger knows, or a file of
/// another zone. The remake replaces the current journal, counts the known transactions past
/// its floor, and names the waiting commands. A journal that replays, or one missing that
/// holds no transaction, which the next update makes again, is refused. So are a zone that the
/// revision does not hold, a command with a revision that a start has not settled, and a
/// `pending.jnl`.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_an_anchor_is_remade_only_where_its_journal_stops_it() {
    let decide = |case: &str| {
        let (dir, first) = match case {
            // A journal in place under the running revision that holds no transaction.
            "missing and empty" => {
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
                (dir, header.id.octets())
            }
            _ => marked(),
        };
        let manager = stopped(&dir);
        let zone = match case {
            "not held" => zone::ZoneId::new("nope-test").unwrap(),
            _ => example_test(),
        };
        match case {
            "lost" | "waiting" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
            }
            "other zone" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    zone: zone::ZoneId::new("other-test").unwrap(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let zones = dir.path().join("state").join(crate::ZONES_DIR);
                let made = Journal::create(&zones, &other).unwrap();
                drop(made);
                let other_file = zones.join("other-test").join(FILE);
                std::fs::rename(other_file, journal(&dir)).unwrap();
            }
            "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
            // The row of journal 1 names no zone, and the file holds it under the header of
            // another zone.
            "no zone" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                let bytes = std::fs::read(journal(&dir)).unwrap();
                let (own, _) = Header::read(&bytes).unwrap();
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    zone: zone::ZoneId::new("other-test").unwrap(),
                    ..own
                };
                let zones = dir.path().join("state").join(crate::ZONES_DIR);
                drop(Journal::create(&zones, &other).unwrap());
                std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
            }
            "unsettled" => {
                manager
                    .control
                    .record(
                        &id("c9"),
                        &origin(),
                        &tadoru_core::Acting::server(),
                        "a change",
                        UnixSeconds::new(260),
                    )
                    .unwrap();
            }
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            // A row from before migration 5, lost: with no file, with the file of this zone, or
            // with a file of another journal of another zone, the remake gives it its zone.
            "no zone, missing" | "no zone, own file" | "no zone, other journal" => {
                let ledger = manager.control.lock_for_tests();
                ledger
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                ledger
                    .execute(
                        "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                drop(ledger);
                if case != "no zone, own file" {
                    std::fs::remove_file(journal(&dir)).unwrap();
                }
                if case == "no zone, other journal" {
                    let other = Header {
                        zone: zone::ZoneId::new("other-test").unwrap(),
                        id: new_id(),
                        base: 0,
                        base_checksum: [0; 32],
                        replacement: None,
                    };
                    let zones = dir.path().join("state").join(crate::ZONES_DIR);
                    drop(Journal::create(&zones, &other).unwrap());
                    std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
                }
            }
            // A crafted cut of journal 1 with the id of zeros, no journal of the chain.
            "zero id" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let zeros = Header {
                    zone: example_test(),
                    id: zone::journal::JournalId::new([0; 16]),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: Some(zone::journal::Replacement::Cut {
                        at: 1,
                        from: zone::journal::JournalId::new(first),
                    }),
                };
                // Written by hand, because the writer refuses a header it cannot read back.
                let mut bytes = Vec::new();
                zeros.write(&mut bytes);
                std::fs::write(journal(&dir), &bytes).unwrap();
            }
            "not a directory" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::fs::write(&directory, b"a file").unwrap();
            }
            #[cfg(unix)]
            "a link to nothing" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::remove_dir_all(&directory).unwrap();
                std::os::unix::fs::symlink(dir.path().join("nowhere"), &directory).unwrap();
            }
            _ => {}
        }
        if case == "waiting" {
            manager
                .control
                .record_without_revision(
                    &id("u0"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["example-test"],
                    UnixSeconds::new(260),
                )
                .unwrap();
            // A command of another zone is not named. One that names no zone, from before
            // migration 5, waits for every zone and is named.
            manager
                .control
                .record_without_revision(
                    &id("u8"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["other-test"],
                    UnixSeconds::new(261),
                )
                .unwrap();
            manager
                .control
                .lock_for_tests()
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                     VALUES ('u9', 'api', 'dfisenko', 'update', 'received', 262)",
                    [],
                )
                .unwrap();
        }
        (manager.stopped().decide_remake(&zone), first)
    };
    for (case, count) in [
        ("lost", 9),
        ("waiting", 9),
        ("other zone", 1),
        ("missing", 1),
        ("no zone, missing", 9),
        ("no zone, own file", 9),
        ("no zone, other journal", 9),
        ("zero id", 1),
    ] {
        let (decided, first) = decide(case);
        let RemakeDecision::Remake(remake) = decided.unwrap() else {
            panic!("{case}: a remake is decided");
        };
        assert_eq!(remake.from, Some(first), "{case}");
        assert_eq!(remake.gone, Gone::PastTheFloor { count }, "{case}");
        let waiting = match case {
            "waiting" => vec![id("u0"), id("u9")],
            _ => Vec::new(),
        };
        assert_eq!(remake.waiting, waiting, "{case}");
    }
    for (case, words) in [
        ("replays", "does not stop it"),
        ("missing and empty", "serves its files"),
        ("no zone", "with no zone"),
        ("not held", "holds no zone"),
        ("unsettled", "settles it first"),
        ("pending", "pending.jnl"),
        ("not a directory", "not a directory"),
        #[cfg(unix)]
        (
            "a link to nothing",
            "is a symbolic link, which is not followed",
        ),
    ] {
        let error = decide(case).0.expect_err("refused");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        assert!(error.to_string().contains(words), "{case}: {error}");
    }
}

/// A read of the ledger that fails inside the reading of the start is no stop for its journal
/// to a remake, which answers it as unreadable, with the reason that the start gives. The
/// cases are the highest sequences of a journal that replays, and the zones of a waiting
/// command where the journal is missing.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_remake() {
    for case in ["highest", "waiting"] {
        let dir = match case {
            "highest" => marked().0,
            _ => {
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
                manager
                    .control
                    .record_without_revision(
                        &id("u0"),
                        &origin(),
                        &tadoru_core::Acting::server(),
                        "update",
                        &["example-test"],
                        UnixSeconds::new(250),
                    )
                    .unwrap();
                std::fs::remove_file(journal(&dir)).unwrap();
                dir
            }
        };
        let manager = stopped(&dir);
        let table = match case {
            "highest" => "journal_highest",
            _ => "command_zones",
        };
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("DROP TABLE {table}"))
            .unwrap();
        let error = manager
            .stopped()
            .decide_remake(&example_test())
            .expect_err("the ledger cannot say");
        assert!(
            matches!(error, JournalCommandError::Unreadable(_)),
            "{case}: {error}"
        );
        let words = match case {
            "highest" => "the ledger cannot say where the journal ends",
            _ => "a waiting command can have written to it",
        };
        assert!(error.to_string().contains(words), "{case}: {error}");
    }
}

/// A stop that comes after a read of the ledger that failed is a failure, not a stop for the
/// journal. A cut made after the marks replays, and with the links unread, the rules without
/// an anchor would read it as a journal that does not hold its marks. A marked zone with no
/// file and no ledger is lost for the start, and a journal with no first revision whose
/// highest sequence is unread is past its end. A journal lost past its end stays a stop for
/// the journal where only the waiting commands are unread, because they decide nothing there.
#[cfg(debug_assertions)]
#[test]
fn a_stop_after_a_failed_read_of_the_ledger_is_a_failure() {
    let failed = |stop: Option<Stop>| matches!(stop, Some(Stop::Failed(_)));
    // A cut of journal 1 at 2, which holds 1 and 2, made after a generation marked 1.
    let (dir, first) = marked();
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(260))
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut {
            at: 2,
            from: zone::journal::JournalId::new(first),
        }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut { from: first, at: 2 },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    for (transaction, _) in &reading.transactions {
        kept.append(transaction).unwrap();
    }
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    drop(manager);
    let manager = stopped(&dir);
    assert!(reading_of(&manager).is_ok(), "the cut replays");
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "links unread");

    // A marked zone with no file and no ledger.
    let (dir, _) = marked();
    std::fs::remove_file(journal(&dir)).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "no ledger");

    // A journal with no first revision, whose highest sequence is unread.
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
    let manager = stopped(&dir);
    assert!(reading_of(&manager).is_ok(), "the zone serves its files");
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_highest")
        .unwrap();
    assert!(failed(reading_of(&manager).err()), "highest unread");

    // A header cut short of a marked zone, with no ledger to say whether it is in place.
    let (dir, _) = marked();
    let whole = std::fs::read(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &whole[..3]).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_links; DROP TABLE journals")
        .unwrap();
    assert!(
        failed(reading_of(&manager).err()),
        "a header cut short, no ledger"
    );

    // A marked journal past its end, with the links unread: a stop after the chain failed.
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = x'{}';
             DROP TABLE journal_links",
            first
                .iter()
                .map(|octet| format!("{octet:02x}"))
                .collect::<String>()
        ))
        .unwrap();
    assert!(
        failed(reading_of(&manager).err()),
        "past its end, links unread"
    );

    // A journal that reads and replays, and that cannot be opened for its appends.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _) = marked();
        std::fs::set_permissions(journal(&dir), std::fs::Permissions::from_mode(0o444)).unwrap();
        let manager = stopped(&dir);
        assert!(failed(reading_of(&manager).err()), "read-only");
        let error = manager
            .stopped()
            .decide_remake(&example_test())
            .expect_err("a file that cannot be opened decides no remake");
        assert!(
            matches!(error, JournalCommandError::Unreadable(_)),
            "{error}"
        );
    }

    // Missing, in place, and waited for, with a ledger that reads: a stop for the journal.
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
    drop(Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(250),
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    drop(manager);
    assert!(
        matches!(reading_of(&stopped(&dir)).err(), Some(Stop::Journal(_))),
        "waited for"
    );

    // Lost past its end, with the waiting commands unread.
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(260),
        )
        .unwrap();
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    ledger.execute_batch("DROP TABLE command_zones").unwrap();
    drop(ledger);
    assert!(
        matches!(reading_of(&manager).err(), Some(Stop::Journal(_))),
        "lost past its end"
    );
}

/// A file whose header has the id of zeros does not read: no generation marks it, the start
/// stops the zone, no update appends to it, and a remake replaces none. Review found such a
/// header marked by a generation, appended to by an update, and named as the journal that a
/// remake replaces, which the ledger refuses.
#[test]
fn a_header_with_the_id_of_zeros_does_not_read() {
    let (dir, manager, _live) = serving();
    let zeros = Header {
        zone: example_test(),
        id: zone::journal::JournalId::new([0; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    zeros.write(&mut bytes);
    std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    generation(&manager, "note", note(), 150);
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    // The generation lists the zone, because nothing says which transactions its files hold.
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(
        record
            .journals
            .iter()
            .all(|marks| marks.base.journal != [0; 16] && marks.head.journal != [0; 16]),
        "{:?}",
        record.journals
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("does not read"),
        "{:?}",
        replayed.stopped
    );
    assert!(
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .is_err()
    );
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
    drop(manager);
    let RemakeDecision::Remake(remake) = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .unwrap()
    else {
        panic!("a remake is decided");
    };
    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
}

/// A zone with no anchor takes a remake. It replaces the journal of the zone that
/// the file holds, or else the last journal that the ledger records for the zone, where that
/// has no link out, and names the highest sequence that the ledger knows of it. A zone that
/// never had a journal replaces none. A journal that the ledger records with no zone is
/// replaced where the file holds it with a header of this zone. Under the header of another
/// zone, it is no journal of this zone, and the remake replaces none.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_no_anchor_replaces_its_last_journal() {
    for case in [
        "no journal",
        "in the file",
        "missing",
        "no zone",
        "no zone, other file",
    ] {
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
        if case != "no journal" {
            // Made under the revision before the running one, so the zone has no anchor.
            manager
                .control
                .record_journal(journal_id, "example-test", 0, [0; 32], made_under)
                .unwrap();
            let zones = dir.path().join("state").join(crate::ZONES_DIR);
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(journal_id).unwrap();
            manager
                .control
                .lock_for_tests()
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 4)",
                    [journal_id.as_slice()],
                )
                .unwrap();
        }
        match case {
            "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
            "no zone" | "no zone, other file" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [journal_id.as_slice()],
                    )
                    .unwrap();
            }
            _ => {}
        }
        if case == "no zone, other file" {
            // The file holds the journal under the header of another zone.
            let other = Header {
                zone: zone::ZoneId::new("other-test").unwrap(),
                ..header.clone()
            };
            let zones = dir.path().join("state").join(crate::ZONES_DIR);
            drop(Journal::create(&zones, &other).unwrap());
            std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
        }
        drop(manager);
        let decided = stopped(&dir).stopped().decide_remake(&example_test());
        let gone = Gone::Replaced {
            journal: journal_id,
            highest: Some(4),
        };
        match case {
            "no journal" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            "no zone, other file" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            _ => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!(remake.from, Some(journal_id), "{case}");
                assert_eq!(remake.gone, gone, "{case}");
            }
        }
    }
}

/// With no anchor, the journal that the file holds comes before the last journal that the
/// ledger records, where it has no link out. Journals a and b are recorded under the
/// revision before the running one, and the file holds a. Where b is no link of a, the remake
/// replaces a, a damaged a too, and names the commands that wait for the zone. So does a where
/// the ledger holds no row of it. Where b replaces a, a has a link out, and the remake replaces
/// b. A file whose header has the id of zeros or names another zone, or whose journal the
/// ledger records for another zone, names no journal of this zone, and the remake replaces b.
#[cfg(debug_assertions)]
#[test]
fn a_zone_with_no_anchor_replaces_the_journal_in_its_file_first() {
    for case in [
        "open",
        "damaged",
        "no row",
        "linked",
        "zero id",
        "other zone row",
        "other zone file",
    ] {
        let (dir, manager, _live) = serving();
        let made_under = manager.generations.current().unwrap().unwrap();
        generation(&manager, "note", note(), 150);
        let a = match case {
            "zero id" => zone::journal::JournalId::new([0; 16]),
            _ => new_id(),
        };
        let b = new_id().octets();
        let zone_of_a = match case {
            "other zone row" => "other-test",
            _ => "example-test",
        };
        if !matches!(case, "zero id" | "no row") {
            manager
                .control
                .record_journal(a.octets(), zone_of_a, 0, [0; 32], made_under)
                .unwrap();
        }
        if case == "linked" {
            manager
                .control
                .record_replacement(
                    b,
                    "example-test",
                    0,
                    [0; 32],
                    made_under,
                    state::Replacement::Remake {
                        from: Some(a.octets()),
                    },
                    state::FreezeRead::Unread,
                )
                .unwrap();
        } else {
            manager
                .control
                .record_journal(b, "example-test", 0, [0; 32], made_under)
                .unwrap();
        }
        let header = Header {
            zone: match case {
                "other zone file" => zone::ZoneId::new("other-test").unwrap(),
                _ => example_test(),
            },
            id: a,
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        if case == "zero id" {
            // Written by hand, because the writer refuses a header it cannot read back.
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::write(journal(&dir), &bytes).unwrap();
        } else {
            drop(Journal::create(&zones, &header).unwrap());
        }
        if case == "other zone file" {
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::rename(zones.join("other-test").join(FILE), journal(&dir)).unwrap();
        }
        if case == "damaged" {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(journal(&dir))
                .unwrap();
            std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
        }
        if case == "open" {
            manager
                .control
                .record_without_revision(
                    &id("u0"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["example-test"],
                    UnixSeconds::new(160),
                )
                .unwrap();
            manager
                .control
                .record_without_revision(
                    &id("u8"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["other-test"],
                    UnixSeconds::new(161),
                )
                .unwrap();
        }
        drop(manager);
        let RemakeDecision::Remake(remake) = stopped(&dir)
            .stopped()
            .decide_remake(&example_test())
            .unwrap()
        else {
            panic!("{case}: a remake is decided");
        };
        let from = match case {
            "open" | "damaged" | "no row" => a.octets(),
            _ => b,
        };
        assert_eq!(remake.from, Some(from), "{case}");
        if case == "no row" {
            let gone = Gone::Replaced {
                journal: from,
                highest: None,
            };
            assert_eq!(remake.gone, gone, "{case}");
        }
        let waiting = match case {
            "open" => vec![id("u0")],
            _ => Vec::new(),
        };
        assert_eq!(remake.waiting, waiting, "{case}");
    }
}

/// The audit rows of the remake commands.
#[cfg(debug_assertions)]
fn remake_rows(dir: &tempfile::TempDir) -> i64 {
    stopped(dir)
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE summary = 'zone journal remake example-test'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// A remake that a crash stops after each step of the order of a new journal is finished by the
/// next run of the command, or by a start and then the command where the start stops the zone,
/// with one audit row. The zone then takes an update. After step 1 the `.new` is no recorded
/// journal, so the next run moves it aside and makes the remake again. After step 2 or 3 the
/// next run puts the recorded remake in place, and after step 4 it records it in place.
#[cfg(debug_assertions)]
#[test]
fn a_remake_stopped_after_each_step_is_finished_with_one_row() {
    for last in 1..=4 {
        for then in ["again", "start"] {
            let (dir, first) = marked();
            stopped(&dir)
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                    [first.as_slice()],
                )
                .unwrap();
            let case = format!("after step {last}, {then}");
            assert!(matches!(
                remake_lost(&dir, "remake-1", last),
                RemakeDecision::Remake(_)
            ));
            if then == "start" {
                // After step 1 the start reads the lost zone as before, and after step 2 the
                // file holds the journal that the recorded remake replaced: both stop the zone.
                // From step 3 on it serves it.
                let (_manager, _live, replayed) = restarted(&dir);
                assert_eq!(replayed.stopped.len(), usize::from(last < 3), "{case}");
            }
            let decided = remake_lost(&dir, "remake-2", 5);
            if last == 1 {
                assert!(matches!(decided, RemakeDecision::Remake(_)), "{case}");
            } else {
                assert!(
                    matches!(decided, RemakeDecision::Finished { .. }),
                    "{case}: {decided:?}"
                );
            }
            assert_eq!(remake_rows(&dir), 1, "{case}");
            // The command leaves its journal in place and recorded so, with no `.new`.
            let bytes = std::fs::read(journal(&dir)).unwrap();
            let (header, _) = Header::read(&bytes).unwrap();
            let row = stopped(&dir).control.journal(header.id.octets()).unwrap();
            assert!(row.is_some_and(|row| row.remake && row.in_place), "{case}");
            assert!(
                !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
                "{case}"
            );
            let (manager, _live, replayed) = restarted(&dir);
            assert!(
                replayed.stopped.is_empty(),
                "{case}: {:?}",
                replayed.stopped
            );
            manager
                .zones()
                .submit_update(command("u2", add("b", 2)), UnixSeconds::new(600))
                .unwrap();
            let place = manager.control.places_of(&id("u2")).unwrap()[0].journal;
            assert_ne!(place, first, "{case}: the update goes to the remake");
        }
    }
}

/// The remake names the journal it replaces in its header, and moves the old file aside only
/// where there is one: a lost journal in place goes to `updates.jnl.replaced`, and a missing
/// one leaves no such file.
#[cfg(debug_assertions)]
#[test]
fn a_remake_links_from_its_journal_and_moves_aside_only_a_file() {
    for missing in [false, true] {
        let (dir, first) = marked();
        stopped(&dir)
            .control
            .lock_for_tests()
            .execute(
                "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
                [first.as_slice()],
            )
            .unwrap();
        if missing {
            std::fs::remove_file(journal(&dir)).unwrap();
        }
        let manager = stopped(&dir);
        let RemakeDecision::Remake(remake) =
            manager.stopped().decide_remake(&example_test()).unwrap()
        else {
            panic!("missing {missing}: a remake is decided");
        };
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let command = state::JournalCommand {
            id: &id("remake-1"),
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal remake example-test",
            now: UnixSeconds::new(500),
        };
        let made = manager.stopped().make_remake(remake, &command).unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (header, _) = Header::read(&bytes).unwrap();
        assert_eq!(header.id.octets(), made, "missing {missing}");
        assert_eq!(
            header.replacement,
            Some(zone::journal::Replacement::Remake {
                from: Some(zone::journal::JournalId::new(first))
            }),
            "missing {missing}"
        );
        let replaced = journal(&dir).with_file_name(format!("{FILE}.replaced"));
        assert_eq!(replaced.exists(), !missing, "missing {missing}");
        if !missing {
            let old = std::fs::read(&replaced).unwrap();
            assert_eq!(Header::read(&old).unwrap().0.id.octets(), first);
        }
    }
}

/// A remake with no journal to replace, which a crash left in `updates.jnl.new` after its row,
/// is finished by the next run, which answers that the work is done: the ledger reads it as a
/// remake of none, though no link names it.
#[cfg(debug_assertions)]
#[test]
fn a_remake_of_none_left_in_its_new_file_is_finished() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 2) else {
        panic!("a zone with no anchor takes a remake");
    };
    assert_eq!((remake.from, remake.gone), (None, Gone::Nothing));
    assert!(matches!(
        remake_lost(&dir, "remake-2", 5),
        RemakeDecision::Finished { .. }
    ));
    assert_eq!(remake_rows(&dir), 1);
}

/// A crash at step 2, a start and an update: the start stops the zone, the update finishes
/// the remake and is refused for the stop, the next start serves the zone, and the next run
/// of the command is refused, because the start does not stop it. One row stays.
#[cfg(debug_assertions)]
#[test]
fn an_update_that_finishes_a_remake_leaves_the_command_nothing_to_do() {
    let (dir, first) = marked();
    stopped(&dir)
        .control
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    assert!(matches!(
        remake_lost(&dir, "remake-1", 2),
        RemakeDecision::Remake(_)
    ));
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(600))
        .expect_err("the zone is stopped");
    assert!(error.to_string().contains("stopped"), "{error}");
    assert!(
        !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
        "the update finished the remake"
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    drop(manager);
    let error = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .expect_err("the zone takes updates");
    assert!(error.to_string().contains("does not stop it"), "{error}");
    assert_eq!(remake_rows(&dir), 1);
}

/// A listed zone with no anchor takes a remake, and then takes updates past a generation and
/// a restart. An update after the remake is kept by a restart.
#[cfg(debug_assertions)]
#[test]
fn a_remade_listed_zone_takes_updates_past_a_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    assert!(matches!(remake.gone, Gone::Replaced { .. }), "{remake:?}");
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(600))
        .unwrap();
    drop(manager);
    drop(live);
    let (manager, live, _replayed) = restarted(&dir);
    assert!(serves(&live, "b"), "a restart keeps the update");
    generation(&manager, "note", note(), 650);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "b"));
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(700))
        .unwrap();
    assert!(serves(&live, "c"));
    assert_eq!(remake_rows(&dir), 1);
}

/// A remake that an earlier run left past step 2 is finished first, and nothing is left to
/// do: a `.new` goes into place, and a file in place that the ledger does not
/// record in place is recorded.
#[cfg(debug_assertions)]
#[test]
fn a_remake_left_by_an_earlier_run_is_finished_by_the_next() {
    for left in ["new", "placed"] {
        let (dir, remake, ledger) = remade(false, |zones, header, _| match left {
            "new" => Journal::write_new(zones, header).unwrap(),
            _ => drop(Journal::create(zones, header).unwrap()),
        });
        drop(ledger);
        let manager = stopped(&dir);
        assert_eq!(
            manager.stopped().decide_remake(&example_test()).unwrap(),
            RemakeDecision::Finished { journal: remake },
            "{left}"
        );
        assert!(
            manager.control.journal(remake).unwrap().unwrap().in_place,
            "{left}"
        );
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(journal(&dir).exists() && !new.exists(), "{left}");
    }
}

/// What an earlier writer left that is no remake is finished, and the decision goes on:
/// a first journal left in `.new`, or in place and recorded out of place, is put
/// and recorded in place, and the zone, which replays, is refused. A remake left in place or
/// in `.new` whose file is damaged after its header, or one that is lost, is no finished
/// remake: the start stops the zone, and a remake of it is decided. A zone with no anchor and
/// no journal decides a remake that replaces none.
#[cfg(debug_assertions)]
#[test]
fn what_is_left_and_no_finished_remake_goes_on_to_the_decision() {
    for case in [
        "new",
        "placed",
        "damaged",
        "new, damaged",
        "placed, lost",
        "no anchor",
    ] {
        let (dir, journal_id) = match case {
            "damaged" | "new, damaged" | "placed, lost" => {
                let (dir, remake, ledger) = remade(false, |zones, header, _| match case {
                    "new, damaged" => Journal::write_new(zones, header).unwrap(),
                    _ => drop(Journal::create(zones, header).unwrap()),
                });
                let file = match case {
                    "new, damaged" => journal(&dir).with_file_name(format!("{FILE}.new")),
                    _ => journal(&dir),
                };
                if case == "placed, lost" {
                    ledger
                        .lock_for_tests()
                        .execute(
                            "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 9)",
                            [remake.as_slice()],
                        )
                        .unwrap();
                } else {
                    let mut file = std::fs::OpenOptions::new().append(true).open(file).unwrap();
                    std::io::Write::write_all(&mut file, &[0xff; 64]).unwrap();
                }
                drop(ledger);
                (dir, remake)
            }
            _ => {
                let (dir, manager, _live) = serving();
                let header = Header {
                    zone: example_test(),
                    id: new_id(),
                    base: 0,
                    base_checksum: [0; 32],
                    replacement: None,
                };
                let revision = manager.generations.current().unwrap().unwrap();
                let zones = dir.path().join("state").join(crate::ZONES_DIR);
                if case != "no anchor" {
                    manager
                        .control
                        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                        .unwrap();
                }
                match case {
                    "new" => Journal::write_new(&zones, &header).unwrap(),
                    "placed" => drop(Journal::create(&zones, &header).unwrap()),
                    _ => {}
                }
                (dir, header.id.octets())
            }
        };
        let manager = stopped(&dir);
        let decided = manager.stopped().decide_remake(&example_test());
        match case {
            "damaged" | "new, damaged" | "placed, lost" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!(remake.from, Some(journal_id), "{case}");
                // A damaged file is no header that the start reads, so it is not recorded in
                // place. A `.new` and a whole header are.
                let row = manager.control.journal(journal_id).unwrap().unwrap();
                assert_eq!(row.in_place, case != "damaged", "{case}");
            }
            "no anchor" => {
                let RemakeDecision::Remake(remake) = decided.unwrap() else {
                    panic!("{case}: a remake is decided");
                };
                assert_eq!((remake.from, remake.gone), (None, Gone::Nothing), "{case}");
            }
            _ => {
                let error = decided.expect_err("the zone replays");
                assert!(
                    error.to_string().contains("does not stop it"),
                    "{case}: {error}"
                );
                let row = manager.control.journal(journal_id).unwrap().unwrap();
                assert!(row.in_place, "{case}");
                assert!(journal(&dir).exists(), "{case}");
            }
        }
    }
}

/// A remake that stopped after step 2, recorded with its link and left in `updates.jnl.new`,
/// is finished by the next update, which makes no second remake and appends to it.
/// The zone is marked, so the current journal of the chain is the remake.
#[cfg(debug_assertions)]
#[test]
fn a_remake_left_in_its_new_file_is_finished_by_the_next_update() {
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
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, _live, _replayed) = restarted(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    let remake = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Remake {
            from: Some(header.id),
        }),
    };
    Journal::write_new(&zones, &remake).unwrap();
    manager
        .control
        .record_replacement(
            remake.id.octets(),
            "example-test",
            0,
            [0; 32],
            running,
            state::Replacement::Remake {
                from: Some(header.id.octets()),
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    assert_eq!(
        manager.control.places_of(&id("u1")).unwrap()[0].journal,
        remake.id.octets()
    );
    assert!(
        manager
            .control
            .journal(remake.id.octets())
            .unwrap()
            .unwrap()
            .in_place
    );
    let rows: i64 = manager
        .control
        .lock_for_tests()
        .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 2, "no second remake");
}

/// A remake is refused where it would put a zone back at files that break a rule, which its
/// journal mends. The remake of `other.test` would serve `mail` as an alias again, which the
/// MX of `example.test` names, so the next start would refuse the set. The check of the set
/// after the remake names the rule.
#[test]
fn a_remake_is_refused_where_the_files_break_a_rule_that_its_journal_mends() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    drop(restarted(&dir));
    refused_with(
        stopped(&dir).stopped().decide_remake(&other_test()),
        "is an alias",
    );
}

/// A zone stopped when an MX came that its files break. `other.test` is stopped, and a
/// generation adds the MX of `example.test` at `mail.other.test`, which counts the stopped
/// zone by its name. A remake of `other.test` would serve `mail` as an alias again.
#[test]
fn a_remake_of_a_zone_stopped_when_the_mx_came_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    other_stopped(&dir, manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    refused_with(
        stopped(&dir).stopped().decide_remake(&other_test()),
        "is an alias",
    );
}

/// `example.test` holds the MX at `mail.other.test`, and the journal of `other.test` turns
/// `mail` into an address. Then the journal of `example.test` is damaged, and with `stopped`
/// the journal of `other.test` too.
fn mx_mended_by_other(stopped: bool) -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete), UnixSeconds::new(200))
        .unwrap();
    let address = update_in(OTHER, &address_record(25), b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    for (name, last) in [("u1", 1), ("u2", 2)] {
        manager
            .zones()
            .submit_update(command(name, add("a", last)), UnixSeconds::new(310))
            .unwrap();
    }
    drop(manager);
    let mut damaged = std::fs::read(journal(&dir)).unwrap();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(journal(&dir), &damaged).unwrap();
    if stopped {
        damage_other(&dir);
    }
    dir
}

/// A remake of a zone whose own record breaks a rule that another zone's journal mends
/// passes, and the next start serves the MX. Where the journal of `other.test` is damaged too,
/// the remake passes as well, because `other.test` counts by its name, and the next start keeps
/// it stopped.
#[test]
fn a_remake_passes_where_another_zones_journal_mends_its_rule() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for other_stopped in [false, true] {
        let dir = mx_mended_by_other(other_stopped);
        drop(restarted(&dir));
        let decided = remake_lost(&dir, "remake-1", 5);
        assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
        let (_manager, live, replayed) = restarted(&dir);
        let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
        let expected = if other_stopped {
            vec![other_test()]
        } else {
            Vec::new()
        };
        assert_eq!(stopped, expected, "{other_stopped}");
        assert!(serves(&live, "mx"), "{other_stopped}");
    }
}

/// Another zone whose journal cannot be read refuses the remake as unreadable, and names that
/// zone. The directory of `other.test` can be passed through and not read.
#[cfg(unix)]
#[test]
fn a_remake_beside_a_journal_that_cannot_be_read_is_unreadable() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    use std::os::unix::fs::PermissionsExt;
    let dir = mx_mended_by_other(false);
    drop(restarted(&dir));
    let directory = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("other-test");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&directory, mode(0o311)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::File::open(&directory).is_ok() {
        std::fs::set_permissions(&directory, mode(0o755)).unwrap();
        return;
    }
    let decided = stopped(&dir).stopped().decide_remake(&example_test());
    std::fs::set_permissions(&directory, mode(0o755)).unwrap();
    match decided {
        Err(JournalCommandError::Unreadable(reason)) => {
            assert!(reason.contains("other-test"), "{reason}");
        }
        other => panic!("an unreadable journal of another zone: {other:?}"),
    }
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    assert!(!new.exists(), "no remake started");
}

/// A remake is refused where another zone's journal breaks a rule with the files of the zone.
/// `other.test` is stopped, and an update of `example.test` adds an MX at
/// `mail.other.test`, which the files of `other.test` hold as an alias. The next start would
/// stop `example.test` for that replay, so the remake of `other.test` is refused.
#[test]
fn a_remake_is_refused_where_another_zones_journal_breaks_the_rule() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    other_stopped(&dir, manager);
    let (manager, _live, _replayed) = restarted(&dir);
    let outcome = manager
        .zones()
        .submit_update(command("e1", mx_at_other_mail()), UnixSeconds::new(300));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    drop(manager);
    refused_with(
        stopped(&dir).stopped().decide_remake(&other_test()),
        "is an alias",
    );
}

/// The remake of a zone with no anchor runs the check too. A rollback lists `other.test`, and
/// its journal is then damaged, so the start stops it. A generation adds the MX of
/// `example.test` at `mail.other.test`, which the files of `other.test` hold as an alias. The
/// remake of `other.test` would serve those files, so it is refused.
#[test]
fn a_remake_of_a_zone_with_no_anchor_is_checked_too() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let listed_from = manager.generations.current().unwrap().unwrap();
    for (name, last) in [("m1", 26), ("m2", 27)] {
        let more = update_in(OTHER, &address_record(last), b"\x04more");
        manager
            .zones()
            .submit_update(command_other(name, more), UnixSeconds::new(200))
            .unwrap();
    }
    generation(&manager, "note", note(), 210);
    generation(&manager, "back", Payload::Rollback { to: listed_from }, 220);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["other-test"]);
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 300);
    drop(manager);
    refused_with(
        stopped(&dir).stopped().decide_remake(&other_test()),
        "is an alias",
    );
}

/// The control of the checks after a journal command: a remake whose result breaks nothing
/// passes.
#[test]
fn a_remake_that_breaks_nothing_passes() {
    let dir = damaged_journal();
    drop(restarted(&dir));
    let decided = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .unwrap();
    assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
}
