//! The checkpoint of a journal through the applier: by hand, by the tick, when the zone is quiet,
//! and with the server stopped.

use super::*;

/// A checkpoint writes the zone at the head into `records.zone`, and its generation records
/// the head as both marks. The next generation keeps that base, a start replays nothing and
/// serves the same records, and the next update appends after the head. The same checkpoint
/// again is answered as the first.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_moves_the_base_to_the_head() {
    let (dir, manager, live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let (marks, listed) = marks_at(&manager, applied.revision.value());
    let marks = marks.expect("the checkpoint marks the zone");
    assert!(!listed);
    assert_eq!((marks.base, marks.base.sequence), (marks.head, 2));
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(
        text.contains("192.0.2.2") && text.contains("( 3 3600"),
        "{text}"
    );
    assert!(serves(&live, "a") && serves(&live, "b"));
    let revisions = manager.control.revisions(None, 10).unwrap().len();
    assert_eq!(
        manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                UnixSeconds::new(310)
            )
            .unwrap(),
        crate::command::Checkpointed::Already {
            revision: applied.revision
        }
    );
    assert_eq!(
        manager.control.revisions(None, 10).unwrap().len(),
        revisions
    );
    // The audit lists the checkpoint, which is a revision.
    let audit = manager.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.revision == Some(applied.revision)),
        "{audit:?}"
    );

    generation(&manager, "note", note(), 320);
    let running = manager.generations.current().unwrap().unwrap();
    assert_eq!(
        marks_at(&manager, running.value()).0.unwrap().base,
        marks.head
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty() && replayed.stopped.is_empty());
    assert!(serves(&live, "a") && serves(&live, "b"));
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(400))
        .unwrap();
    assert_eq!(transactions(&dir).last(), Some(&(3, 3, 4)));
    assert!(serves(&live, "c"));
}

/// A full set notes the zones with updates due for room, and the tick checkpoints such a zone
/// though it is below every limit and has a policy. Then the add that waited applies. Review
/// found the tick dropping such an entry, so the set stayed full for good.
#[test]
fn the_tick_checkpoints_a_zone_noted_for_room_below_its_limits() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(210))
        .unwrap();
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let other = zone::ZoneId::new("other-test").unwrap();
    let other_bound = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &other)
        .unwrap()
        .text_bound();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let now =
        total + (text_bound(&live) - size("example-test")) + (other_bound - size("other-test"));
    manager.set_room_for_tests(u64::MAX, now + 50);
    let refused = manager
        .zones()
        .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(220));
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "{refused:?}"
    );
    let ran = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(300),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ran, Some((zone, Ok(crate::command::Checkpointed::Made(_)))) if *zone == other),
        "{ran:?}"
    );
    manager
        .zones()
        .submit_update(command("u3", add("h2", 2)), UnixSeconds::new(310))
        .unwrap();
    assert!(serves(&live, "h2"));
}

/// A checkpoint is never refused by the room of the set, even past the whole and where the
/// room of the running revision is unknown: it never leaves the count past the whole.
#[test]
fn a_checkpoint_is_never_refused_by_the_room_of_the_set() {
    let (_dir, mut manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.live = None;
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    assert_eq!(room_warnings(), warned, "not counted");
}

/// A checkpoint keeps the layout of a zone with a long comment after an add, where the kept
/// text fits one master file and the set that the other zones leave. Past the set it writes
/// the export, which the bound holds.
#[test]
fn a_checkpoint_keeps_its_layout_where_it_fits_and_writes_the_export_past_the_set() {
    let kept = |set: Option<u64>| {
        let (_dir, manager, live) = serving();
        // The comment comes by a hand edit, before any update, which a test lets through.
        crate::command::hand_edit::uncheck_hand_edits();
        let records = format!("{ZONE_RECORDS}; {}\\n", "c".repeat(4000));
        generation(
            &manager,
            "long-comment",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records.clone(),
            },
            150,
        );
        assert!(text_bound(&live) < u64::try_from(records.len()).unwrap());
        manager
            .zones()
            .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
            .unwrap();
        if let Some(set) = set {
            manager.set_room_for_tests(u64::MAX, set);
        }
        let applied = made(manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        ));
        let files = manager.files_of(applied.revision).unwrap();
        let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
        assert!(serves(&live, "h1"));
        let text = String::from_utf8_lossy(text).into_owned();
        (
            text.contains("cccc"),
            text.len() as u64 <= text_bound(&live),
        )
    };
    assert!(kept(None).0, "the comment stays");
    let (comment, within) = kept(Some(1500));
    assert!(!comment && within, "past the set, the export");
}

/// A zone over the cap of one master file before any writer counted it shrinks by an update,
/// and its checkpoint keeps no layout past that cap, so it writes the export.
#[test]
fn a_checkpoint_of_a_zone_over_the_cap_writes_no_layout_past_it() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let comment = format!("; {}\n", "c".repeat(4000));
    let records = format!("{ZONE_RECORDS}old IN A 192.0.2.9\n{comment}");
    generation(
        &manager,
        "over-the-cap",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: records,
        },
        150,
    );
    manager.set_room_for_tests(2000, u64::MAX);
    let removal = update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 9], b"\x03old");
    manager
        .zones()
        .submit_update(command("u1", removal), UnixSeconds::new(200))
        .unwrap();
    assert!(!serves(&live, "old"));
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    assert!(text.len() <= 2000, "{}", String::from_utf8_lossy(text));
}

/// A checkpoint by hand records the origin that its caller gives, where the tick records the
/// zone. It refuses while the ledger holds a command that a start settles first, as a freeze
/// does, because a revision before that would leave the command overtaken. It refuses a
/// running revision whose files do not match their record before its fast path of a zone at
/// its files. Review found all three.
#[test]
fn a_checkpoint_by_hand_records_its_origin_and_refuses_what_a_start_settles_first() {
    let by_hand = crate::command::tests::by_hand;
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let row = manager.control.get(&applied.id).unwrap().unwrap();
    assert_eq!(row.origin, by_hand());

    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(310))
        .unwrap();
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command("staged", sized_note("staged", 10)),
            UnixSeconds::new(320),
        )
    }));
    assert!(crashed.is_err(), "the crash came");
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::new(Live::starting()));
    let before = manager.generations.current().unwrap();
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(330),
        )
        .unwrap_err();
    assert!(
        matches!(error, crate::CommandError::Unfinished { .. }),
        "a typed refusal: {error}"
    );
    let error = error.to_string();
    assert!(error.contains("recovery has not settled it"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), before);
    manager.recover(UnixSeconds::new(340)).unwrap();
    assert_ne!(manager.generations.current().unwrap(), before, "activated");

    // The zone at its files, so the next checkpoint takes the fast path.
    made(manager.zones().checkpoint(
        &example_test(),
        (
            by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(345),
    ));
    let revision = manager.generations.current().unwrap().unwrap();
    let file = manager
        .generations
        .directory(revision)
        .join("zones/example-test/zone.toml");
    let mut text = std::fs::read_to_string(&file).unwrap();
    text.push_str("# changed in place\n");
    std::fs::write(&file, text).unwrap();
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(350),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("zone.toml"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), Some(revision));
}

/// A checkpoint by hand of a zone whose state a later change or a start settles is a typed
/// conflict, never a configuration that does not validate: a zone that this process holds
/// stopped, and a frozen zone. Review found both answered as `invalid-configuration`.
#[test]
fn a_checkpoint_by_hand_names_the_state_of_the_zone_in_its_way() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test stops it"))
    });
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap_err();
    assert!(
        matches!(error, crate::CommandError::ZoneState(_)),
        "{error}"
    );
    manager.locked_for_tests(|locked| locked.zone_book().clear_stops_for_tests());
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(310),
        )
        .unwrap();
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap_err();
    assert!(matches!(error, crate::CommandError::Frozen(_)), "{error}");
}

/// A checkpoint is refused for a zone that it cannot bind: one with nothing past its base, one
/// that this process holds stopped, one whose last update did not settle, and one whose
/// journal moved since the checkpoint was asked for. A zone with no journal is refused before
/// a revision is spent.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_is_refused_for_a_zone_it_cannot_bind() {
    let refusal = |manager: &ConfigManager, words: &str| {
        let error = manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            )
            .expect_err(words);
        assert!(error.to_string().contains(words), "{words}: {error}");
    };
    // No revision is spent where the refusal comes before the row.
    let spent = |manager: &ConfigManager| manager.control.revisions(None, 10).unwrap().len();
    let (dir, manager, _live) = serving();
    let before = spent(&manager);
    refusal(&manager, "it has no journal");
    assert_eq!(spent(&manager), before);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    drop(Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap());
    refusal(&manager, "nothing in its journal is past the base");
    assert_eq!(spent(&manager), before);
    // A journal with history that nothing places against the files is refused with the reason
    // of the reading.
    let (unplaced, other, _live) = serving();
    let unplaced_header = Header {
        id: new_id(),
        ..header.clone()
    };
    let mut made = Journal::create(
        &unplaced.path().join("state").join(crate::ZONES_DIR),
        &unplaced_header,
    )
    .unwrap();
    made.append(&Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 1,
        command: [5; 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(made);
    refusal(&other, "does not say that the journal was made");
    // Once a generation marks the empty journal at its base, the checkpoint is done already.
    generation(&manager, "note", note(), 250);
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(300)
        ),
        Ok(crate::command::Checkpointed::Already { .. })
    ));

    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    refusal(&manager, "the zone is stopped");
    // A checkpoint submitted as a command is refused the same way.
    let head = manager.journal_head(&example_test()).unwrap();
    let direct = |name: &str, head| Command {
        id: id(name),
        origin: origin(),
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Checkpoint {
            zone: example_test(),
            head,
        },
    };
    let error = manager
        .submit(direct("direct", head), UnixSeconds::new(300))
        .unwrap_err();
    assert!(error.to_string().contains("the zone is stopped"), "{error}");
    manager.locked_for_tests(|locked| locked.zone_book().clear_stops_for_tests());
    let before = spent(&manager);
    let known = manager.control.places_of(&id("u1")).unwrap()[0];
    manager
        .heads
        .lock()
        .unwrap()
        .insert(example_test(), Head::Unsettled { known });
    refusal(&manager, "did not settle");
    manager.heads.lock().unwrap().clear();
    assert_eq!(spent(&manager), before);

    let mut stale = head;
    stale.sequence = 0;
    let error = manager
        .submit(direct("stale", stale), UnixSeconds::new(300))
        .expect_err("the journal moved");
    assert!(error.to_string().contains("moved since"), "{error}");
    // A torn tail is no head to checkpoint, until the next start cuts it.
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(journal(&dir), &torn).unwrap();
    refusal(&manager, "ends in a torn append");
    std::fs::write(journal(&dir), &whole).unwrap();
    assert!(
        manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                UnixSeconds::new(310)
            )
            .is_ok()
    );
}

/// A checkpoint that fails after its row is no answer for the next one: the second attempt at
/// the same head is a command of its own, and it is made.
#[test]
fn a_checkpoint_that_failed_after_its_row_is_tried_again() {
    let (_dir, manager, _live) = serving();
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let failing = Arc::clone(&fail);
    let manager = manager.with_preflight(Box::new(move |_: &settings::Snapshot| {
        if failing.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::MachineRefusal::Bind(
                crate::command::SettingRefusal::new("listen", "a preflight that fails once"),
            ));
        }
        Ok(())
    }));
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap_err();
    assert!(error.to_string().contains("fails once"), "{error}");
    assert!(
        !fail.load(std::sync::atomic::Ordering::SeqCst),
        "the row was written"
    );
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(310),
    ));
}

/// A rollback to the generation before a checkpoint lists the zone again at the same head, and
/// the next checkpoint binds the journal to the files it put back: the history that those files
/// lack is not served, as the maintainer decided, and the zone takes the next update.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_after_a_rollback_binds_the_files_put_back() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let before = manager.generations.current().unwrap().unwrap();
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    generation(&manager, "back", Payload::Rollback { to: before }, 310);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(
        marks_at(&manager, running.value()).1,
        "the rollback lists the zone"
    );

    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(320),
    ));
    let (marks, listed) = marks_at(&manager, applied.revision.value());
    assert!(!listed);
    assert_eq!(marks.expect("marked").base.sequence, 1);
    assert!(
        !serves(&live, "a"),
        "the history that the files lack is dropped"
    );
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(400))
        .unwrap();
    assert!(serves(&live, "b"));
    assert_eq!(transactions(&dir).last().map(|t| t.0), Some(2));
}

/// A checkpoint first finishes what a writer of the journal left: a `.new` that no
/// ledger row names goes aside, and a `.new` that the ledger records as the current journal
/// goes into place, with the old file in place or moved aside. The checkpoint then marks the
/// journal in place.
#[test]
fn a_checkpoint_finishes_a_journal_that_a_writer_left() {
    for step in ["written", "recorded", "old moved aside"] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let (_, reading) = Journal::open(&zones, &example_test()).unwrap();
        let old = reading.header.id.octets();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: reading.header.base,
            base_checksum: reading.header.base_checksum,
            replacement: Some(zone::journal::Replacement::Cut {
                at: 1,
                from: zone::journal::JournalId::new(old),
            }),
        };
        Journal::copy_new(&zones, &header, &std::fs::read(journal(&dir)).unwrap()).unwrap();
        if step != "written" {
            let revision = manager.generations.current().unwrap().unwrap();
            manager
                .control
                .record_replacement(
                    header.id.octets(),
                    "example-test",
                    header.base,
                    header.base_checksum,
                    revision,
                    state::Replacement::Cut { from: old, at: 1 },
                    state::FreezeRead::Unread,
                )
                .unwrap();
        }
        if step == "old moved aside" {
            std::fs::rename(
                journal(&dir),
                zones.join("example-test/updates.jnl.replaced"),
            )
            .unwrap();
        }
        let applied = made(manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        ));
        let marks = marks_at(&manager, applied.revision.value())
            .0
            .expect("marked");
        let current = if step == "written" {
            old
        } else {
            header.id.octets()
        };
        assert_eq!(marks.base.journal, current, "{step}");
        assert!(
            !zones.join("example-test/updates.jnl.new").exists(),
            "{step}"
        );
    }
}

/// A checkpoint binds a listed zone to its files where its journal is whole: the zone is no
/// longer listed, its marks are the end of its journal, and it takes the next update.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_binds_a_listed_zone() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    // The ledger loses the table of the highest places, as a rename loses it, and gets it
    // back at the drop.
    let lost = manager.control.lose_table_for_tests("journal_highest");
    generation_of_files(&manager, "note", note(), 250);
    drop(lost);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running.value()).1, "the zone is listed");
    // A start serves the files of the listed zone, and the health report names it.
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    assert!(!manager.zones().zone_states(&live.snapshot()).is_empty());

    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    let (marks, listed) = marks_at(&manager, applied.revision.value());
    assert!(!listed);
    let marks = marks.expect("the checkpoint marks the zone");
    assert_eq!(marks.base.journal, header.id.octets());
    assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(400))
            .unwrap(),
        UpdateDone::Applied
    );
}

/// The checkpoint with the server stopped, as [`crate::StoppedHandle::checkpoint_with_server_stopped`]
/// makes it for `example-test`.
fn stopped_checkpoint(
    manager: &ConfigManager,
    now: i64,
) -> Result<crate::StoppedCheckpoint, crate::CommandError> {
    manager.stopped().checkpoint_with_server_stopped(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(now),
    )
}

/// A checkpoint with the server stopped asks the barrier of a change of records before any
/// read: a zone that owes a result is refused with the barrier, though an unfinished command
/// would refuse it too.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_with_the_server_stopped_asks_the_barrier_first() {
    let (dir, manager, _live) = serving();
    manager
        .control
        .lock_for_tests()
        .execute(
            "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
             generation, received_at, finished_at) \
             VALUES ('u9', NULL, 'api', 'op', 'waits', 'received', NULL, NULL, 50, NULL)",
            [],
        )
        .unwrap();
    drop(manager);
    let (manager, _live) = stopped_manager(&dir);
    let unfinished = stopped_checkpoint(&manager, 300).expect_err("a command waits");
    assert!(
        unfinished.to_string().contains("Start the server once"),
        "{unfinished}"
    );
    manager.owed.lock().unwrap().insert(
        Some(example_test()),
        crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
    );
    let owed = stopped_checkpoint(&manager, 310).expect_err("the zone owes a result");
    assert!(owed.to_string().contains("owes the result"), "{owed}");
}

/// The tick takes a due zone that owes the result of a change of records from the queue alone
/// and refuses it with the barrier, though the pointer of the running revision does not read.
/// Its failure is kept, and it stays failed while it owes the result.
#[test]
fn the_tick_refuses_an_owed_zone_before_it_reads_the_revision() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    crate::note_due_for_tests(&manager, &example_test());
    manager.owed.lock().unwrap().insert(
        Some(example_test()),
        crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
    );
    let pointer = dir.path().join("state").join("generations").join("current");
    let kept = std::fs::read(&pointer).unwrap();
    std::fs::write(&pointer, b"not a revision").unwrap();
    assert!(manager.generations.current().is_err());
    let ticked = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(300),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ticked, Some((zone, Err(error))) if zone == &example_test()
            && error.to_string().contains("owes the result")),
        "{ticked:?}"
    );
    std::fs::write(&pointer, kept).unwrap();
    let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(400), later, false)
            .is_none()
    );
    let checkpoints = manager.checkpoints.lock().unwrap();
    assert!(checkpoints.failed.contains_key(&example_test()));
    assert!(!checkpoints.due.contains_key(&example_test()));
}

/// A checkpoint with the server stopped keeps the layout of the zone, because it serves the
/// running revision first and so knows the room that the other zones leave, and says so. A
/// checkpoint by hand on a manager that serves nothing has no room, and writes the export.
/// The audit names the person.
#[test]
fn a_checkpoint_with_the_server_stopped_keeps_its_layout_once_the_revision_serves() {
    let kept = |stopped: bool| {
        let (dir, manager, _live) = serving();
        crate::command::hand_edit::uncheck_hand_edits();
        let records = format!("{ZONE_RECORDS}; {}\n", "c".repeat(4000));
        generation(
            &manager,
            "long-comment",
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: records,
            },
            150,
        );
        manager
            .zones()
            .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        let (manager, live) = stopped_manager(&dir);
        let applied = if stopped {
            let done = stopped_checkpoint(&manager, 300).unwrap();
            assert!(serves(&live, "h1"), "the served zone holds its journal");
            assert_eq!(done.unserved, None);
            assert!(done.layout_kept);
            made(Ok(done.checkpointed))
        } else {
            made(manager.zones().checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
            ))
        };
        let row = manager.control.get(&applied.id).unwrap().unwrap();
        assert_eq!(row.origin, crate::command::tests::by_hand());
        let files = manager.files_of(applied.revision).unwrap();
        let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
        let text = String::from_utf8_lossy(text).into_owned();
        assert!(text.contains("h1"), "the update: {text}");
        text.contains("cccc")
    };
    assert!(kept(true), "served, the comment stays");
    assert!(!kept(false), "with nothing served, the export");
}

/// A checkpoint with the server stopped binds a listed zone, as it does with the server
/// running. The freeze of the listed zone before it names the command. Review found it
/// naming a checkpoint by hand for every zone at its files, which the checkpoint refuses.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_with_the_server_stopped_binds_a_listed_zone() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    // The ledger loses the table of the highest places, as a rename loses it, and gets it
    // back at the drop.
    let lost = manager.control.lose_table_for_tests("journal_highest");
    generation_of_files(&manager, "note", note(), 250);
    drop(lost);
    drop(manager);

    let (manager, _live) = stopped_manager(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running.value()).1, "the zone is listed");
    let frozen = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-listed"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(280),
        )
        .unwrap_err()
        .to_string();
    assert!(
        frozen.contains("`tadoru zone checkpoint example-test`"),
        "{frozen}"
    );
    let applied = made(Ok(stopped_checkpoint(&manager, 300).unwrap().checkpointed));
    let (marks, listed) = marks_at(&manager, applied.revision.value());
    assert!(!listed);
    assert_eq!(
        marks.expect("the checkpoint marks the zone").base.journal,
        header.id.octets()
    );
}

/// The checkpoint with the server stopped runs on a manager that the command line opened with
/// a live pointer of its own alone. It refuses one with no live pointer, and one that serves a
/// revision, as a server's does, and writes nothing.
#[test]
fn a_checkpoint_with_the_server_stopped_needs_a_live_pointer_that_serves_nothing() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let before = manager.generations.current().unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("serves a server"), "{error}");
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("no live pointer"), "{error}");
    assert_eq!(manager.generations.current().unwrap(), before);
}

/// The checkpoint with the server stopped refuses, before any write, the states that a start
/// settles first: a staged command, which a revision before it would leave overtaken, a
/// running revision that does not verify, an edit in the config root that the projection would
/// write over, and a new journal that a writer left. After each refusal the recovery still
/// activates the staged command. Review found the command overtaking it.
#[test]
fn a_checkpoint_with_the_server_stopped_refuses_what_a_start_settles_first() {
    let refused = |prepare: &dyn Fn(&tempfile::TempDir), words: &str| {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        prepare(&dir);
        let state = tree(&dir.path().join("state"));
        let config = tree(&dir.path().join("config"));
        let rows = ledger(&dir);
        let (manager, live) = stopped_manager(&dir);
        let before = manager.generations.current().unwrap();
        let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
        assert!(error.contains(words), "{words}: {error}");
        assert_eq!(manager.generations.current().unwrap(), before, "{words}");
        assert_eq!(live.revision(), Live::NOTHING_PUBLISHED, "{words}");
        assert_eq!(tree(&dir.path().join("state")), state, "{words}");
        assert_eq!(tree(&dir.path().join("config")), config, "{words}");
        assert_eq!(ledger(&dir), rows, "{words}: the ledger");
        (dir, manager)
    };

    let (dir, manager) = refused(
        &|dir| {
            let (manager, _live) = stopped_manager(dir);
            crate::command::CRASH_BEFORE
                .with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                manager.submit(
                    crate::command::tests::command("staged", sized_note("staged", 10)),
                    UnixSeconds::new(250),
                )
            }));
            assert!(crashed.is_err(), "the crash came");
            crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
        },
        "a start settles it first. Start the server once, stop it, and run this again",
    );
    // The checkpoint by hand of a running server says no more than the reason: the way out
    // with the server stopped is not its way out.
    let online = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap_err()
        .to_string();
    assert!(online.contains("recovery has not settled it"), "{online}");
    assert!(!online.contains("Start the server once"), "{online}");
    let staged = manager.generations.current().unwrap();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager.recover(UnixSeconds::new(400)).unwrap();
    assert_ne!(manager.generations.current().unwrap(), staged, "activated");

    refused(
        &|dir| {
            let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
            let revision = manager.generations.current().unwrap().unwrap();
            let file = manager
                .generations
                .directory(revision)
                .join("zones/example-test/zone.toml");
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("# changed in place\n");
            std::fs::write(&file, text).unwrap();
        },
        "zone.toml",
    );
    refused(
        &|dir| {
            let file = dir.path().join("config/zones/example-test/records.zone");
            let mut text = std::fs::read_to_string(&file).unwrap();
            text.push_str("; an edit that the server has not taken\n");
            std::fs::write(&file, text).unwrap();
        },
        "holds an edit",
    );
    refused(
        &|dir| {
            let new = dir
                .path()
                .join("state")
                .join(crate::ZONES_DIR)
                .join("example-test")
                .join(format!("{FILE}.new"));
            std::fs::write(new, b"left by a writer").unwrap();
        },
        "updates.jnl.new",
    );
}

/// The checkpoint with the server stopped runs the preflight of this machine on the running
/// revision before the row of its command, so a machine that the revision does not fit gets a
/// refusal with nothing recorded. Review found the refusal after the row.
#[test]
fn a_checkpoint_with_the_server_stopped_runs_the_preflight_before_its_row() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let rows = ledger(&dir);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_preflight(Box::new(|_: &settings::Snapshot| {
            Err(crate::MachineRefusal::Bind(
                crate::command::SettingRefusal::new("listen", "no listener binds here"),
            ))
        }));
    let before = manager.generations.current().unwrap();
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("no listener binds here"), "{error}");
    assert!(
        error.contains("does not pass the checks of this machine"),
        "{error}"
    );
    assert_eq!(manager.generations.current().unwrap(), before);
    assert_eq!(ledger(&dir), rows, "no row");
}

/// A zone whose own journal ends in a torn append, which the start cuts, is refused with that
/// reason by the checkpoint with the server stopped, and not as an update that did not settle.
/// Review found the serve turning its head unsettled.
#[test]
fn a_checkpoint_with_the_server_stopped_names_a_torn_append_of_its_zone() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[whole.len() - 3..]);
    std::fs::write(journal(&dir), &torn).unwrap();
    let (manager, _live) = stopped_manager(&dir);
    let error = stopped_checkpoint(&manager, 300).unwrap_err().to_string();
    assert!(error.contains("ends in a torn append"), "{error}");
    assert!(!error.contains("did not settle"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), torn, "nothing cut");
}

/// The failed rows of checkpoints in the ledger.
fn failed_checkpoints(manager: &ConfigManager) -> usize {
    manager
        .control
        .revisions(None, 1_000)
        .unwrap()
        .iter()
        .filter(|row| row.state == CommandState::Failed && row.summary.starts_with("checkpoint"))
        .count()
}

/// The checkpoint triggers, with the limits of the manager made small. Past the
/// limit of transactions after the base, an update makes its zone due, and the next tick
/// checkpoints it once. A start that finds a zone past its limit makes it due too. After the
/// checkpoint, the zone is due again only past the limit once more. A deleted journal of a
/// checkpointed zone comes back on its own: the files hold every transaction that the ledger
/// knows, so the zone serves them and the next update makes a new journal.
#[test]
fn a_zone_past_its_limit_of_transactions_is_checkpointed_once() {
    let t0 = std::time::Instant::now();
    let (dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 3, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "three stand");
    update_n(&manager, 3, 200);
    assert!(due(&manager));
    // Not run here: a restart finds the zone due by itself.
    drop(manager);
    let (manager, live, _replayed) = restarted_with(&dir, |manager| {
        crate::set_checkpoint_limits_for_tests(manager, 3, u64::MAX)
    });
    let ran = manager
        .zones()
        .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), false);
    assert!(
        matches!(&ran, Some((zone, Ok(_))) if *zone == example_test()),
        "{ran:?}"
    );
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(310), at(t0, 310), false)
            .is_none()
    );
    assert!(serves(&live, "h3"));
    for n in 4..7 {
        update_n(&manager, n, 320);
    }
    assert!(!due(&manager), "three past the checkpoint stand");
    update_n(&manager, 7, 320);
    assert!(due(&manager));
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(330), at(t0, 330), false),
        Some((_, Ok(_)))
    ));

    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty() && serves(&live, "h0"));
    manager
        .zones()
        .submit_update(command("again", add("z", 9)), UnixSeconds::new(400))
        .unwrap();
    assert!(serves(&live, "z"));
}

/// Past the limit of bytes after the base, an update makes its zone due, whatever the count.
/// Updates after a real checkpoint count from its base, so a deleted journal with two of them
/// is lost past the checkpoint, and a remake counts the two as gone.
#[test]
fn a_zone_past_its_limit_of_bytes_is_due_and_counts_from_its_checkpoint() {
    let t0 = std::time::Instant::now();
    // The bytes of one frame of these updates, from a zone of its own.
    let frame = {
        let (dir, manager, _live) = serving();
        update_n(&manager, 0, 200);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (_, header) = Header::read(&bytes).unwrap();
        u64::try_from(bytes.len() - header).unwrap()
    };
    // One frame and a half: the second frame of the same size passes it.
    let (dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, u64::MAX, frame + frame / 2);
    update_n(&manager, 0, 200);
    assert!(!due(&manager), "one frame stands");
    update_n(&manager, 1, 210);
    assert!(due(&manager));
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(250), at(t0, 250), false)
            .is_some()
    );
    update_n(&manager, 2, 260);
    assert!(!due(&manager), "one past the checkpoint stands");
    update_n(&manager, 3, 270);
    assert!(due(&manager));
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "the journal is lost past the checkpoint"
    );
    let RemakeDecision::Remake(remake) = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .unwrap()
    else {
        panic!("a remake is decided");
    };
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
}

/// Past the limit of the replay work, the sizes of the zone after each transaction past its
/// base summed, an update makes its zone due, though it passes no other limit. A start that
/// finds such a zone makes it due too, and the tick checkpoints it.
#[test]
fn a_zone_past_its_limit_of_replay_is_due() {
    let (dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    // Each update adds one record to the three of the zone, so six of them make a work of
    // 4 + 5 + 6 + 7 + 8 + 9.
    for n in 0..6 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "a work of 39 stands");
    update_n(&manager, 6, 200);
    assert!(due(&manager), "49 passes");
    drop(manager);
    let (manager, _live, _replayed) =
        restarted_with(&dir, |manager| manager.set_checkpoint_replay_for_tests(40));
    assert!(due(&manager), "at the start");
    quiet_ran(
        &manager,
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(300),
            std::time::Instant::now(),
            false,
        ),
    );
}

/// A due zone whose replay work passes twice its limit gives way no longer to waiting updates.
#[test]
fn a_zone_past_twice_its_limit_of_replay_gives_way_no_longer() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 60), true)
            .is_none(),
        "a work of 49 gives way"
    );
    for n in 7..10 {
        update_n(&manager, n, 200);
    }
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(310), at(t0, 70), true),
    );
}

/// While updates wait, a tick passes over an older due zone that gives way, and checkpoints a
/// newer one whose replay work passes twice its limit.
#[test]
fn a_pressing_zone_behind_one_that_gives_way_is_checkpointed() {
    let (_dir, manager, _live) = serving();
    manager.set_checkpoint_replay_for_tests(40);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `example-test` is due first, with a work of 49, which gives way.
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    assert!(due(&manager));
    std::thread::sleep(std::time::Duration::from_millis(5));
    // `other-test` is due after it, with a work of 4 + 5 + ... + 13, past twice 40.
    let other = zone::ZoneId::new("other-test").unwrap();
    for last in 1..=10 {
        let mut change = command(&format!("o{last}"), other_update(last));
        if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
            *zone = other.clone();
        }
        change.origin = ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        };
        manager
            .zones()
            .submit_update(change, UnixSeconds::new(200))
            .unwrap();
    }
    let ran = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(300),
        std::time::Instant::now(),
        true,
    );
    assert!(
        matches!(&ran, Some((zone, Ok(crate::command::Checkpointed::Made(_)))) if *zone == other),
        "{ran:?}"
    );
    assert!(due(&manager), "the older one still gives way");
}

/// A failed checkpoint of a large zone is tried again after fewer transactions: the limit of
/// the replay over the records of the zone.
#[test]
fn a_failed_large_zone_is_tried_again_after_fewer_transactions() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    manager.set_checkpoint_replay_for_tests(40);
    for n in 0..7 {
        update_n(&manager, n, 200);
    }
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 60), false),
        Some((_, Err(_)))
    ));
    assert_eq!(
        manager.checkpoints.lock().unwrap().failed[&example_test()].step,
        4,
        "40 over 10 records"
    );
    for n in 7..10 {
        update_n(&manager, n, 200);
    }
    assert!(!due(&manager), "three past the place that failed");
    update_n(&manager, 10, 200);
    assert!(due(&manager), "the fourth");
}

/// A due zone gives way to waiting updates, until it has waited the bound: then it runs while
/// they wait. Two due zones run one a tick, the one due longest first.
#[test]
fn a_tick_runs_one_due_zone_and_gives_way_to_updates_for_a_bound() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `other-test` sorts after `example-test`, and is due first.
    let other = zone::ZoneId::new("other-test").unwrap();
    for (n, last) in [(0, 1), (1, 2)] {
        let mut change = command(&format!("o{n}"), other_update(last));
        if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
            *zone = other.clone();
        }
        change.origin = ChangeOrigin::DynamicUpdate {
            zone: "other-test".into(),
        };
        manager
            .zones()
            .submit_update(change, UnixSeconds::new(200))
            .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    update_n(&manager, 0, 210);
    update_n(&manager, 1, 210);
    assert_eq!(manager.checkpoints.lock().unwrap().due.len(), 2);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), true)
            .is_none(),
        "updates wait"
    );
    let first = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap()),
        at(t0, 200 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap()),
        true,
    );
    assert!(
        matches!(&first, Some((zone, Ok(_))) if *zone == other),
        "{first:?}"
    );
    assert_eq!(
        manager.checkpoints.lock().unwrap().due.len(),
        1,
        "one a tick"
    );
    let second = manager
        .zones()
        .run_one_due_checkpoint(UnixSeconds::new(900), at(t0, 900), false);
    assert!(
        matches!(&second, Some((zone, Ok(_))) if *zone == example_test()),
        "{second:?}"
    );
}

/// A tick reads the zone again under the lock, just before the checkpoint. A zone that a
/// generation listed since it was noted, with no anchor, loses its entries, takes no
/// checkpoint and stays listed. So does such a zone whose failed entry a new revision brought
/// back. A zone no longer past a limit loses its entry, and the tick does nothing.
#[test]
fn a_tick_reads_the_zone_again_before_its_checkpoint() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let t0 = std::time::Instant::now();
    let revisions = |manager: &ConfigManager| manager.control.revisions(None, 1_000).unwrap().len();
    let entries = |manager: &ConfigManager| {
        let checkpoints = manager.checkpoints.lock().unwrap();
        checkpoints.due.len() + checkpoints.failed.len()
    };
    // Due, then listed.
    let (_dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    assert!(due(&manager));
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    let before = revisions(&manager);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), false)
            .is_none()
    );
    assert_eq!(revisions(&manager), before, "no checkpoint");
    assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
    assert_eq!(entries(&manager), 0);

    // Failed, then listed by a new revision.
    let (_dir, manager, _live, fail) = failing();
    crate::set_checkpoint_limits_for_tests(&manager, 2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(200), at(t0, 200), false),
        Some((_, Err(_)))
    ));
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    with_records(&manager, "host IN A 192.0.2.80\n");
    let before = revisions(&manager);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(260), at(t0, 260), false)
            .is_none()
    );
    assert_eq!(
        revisions(&manager),
        before,
        "no checkpoint and no failed row"
    );
    assert_eq!(running_record(&manager).1, ["example-test"]);
    assert_eq!(entries(&manager), 0);

    // Noted below the limits, as an update that waited behind a checkpoint notes it.
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    crate::note_due_for_tests(&manager, &example_test());
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), false)
            .is_none()
    );
    assert_eq!(entries(&manager), 0, "the stale entry is gone");
}

/// A checkpoint that panics in its tick leaves its zone due.
#[test]
fn a_tick_that_panics_leaves_its_zone_due() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let manager = manager.with_commit(Box::new(move |_: &settings::Snapshot| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a commit hook that panics once");
        }
    }));
    crate::set_checkpoint_limits_for_tests(&manager, 2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let ticked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), false)
    }));
    assert!(ticked.is_err());
    assert!(due(&manager), "the zone is due again");
}

/// A checkpoint that keeps failing is tried again only after its interval, with no update, or
/// under another revision, and its updates add one try for each hundred of them.
#[test]
fn a_failed_checkpoint_is_tried_again_after_its_interval_a_revision_or_a_hundred_updates() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    crate::set_checkpoint_limits_for_tests(&manager, 3, u64::MAX);
    let set = |on: bool| fail.store(on, std::sync::atomic::Ordering::SeqCst);
    for n in 0..4 {
        update_n(&manager, n, 200);
    }
    set(true);
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(200), at(t0, 200), false),
        Some((_, Err(_)))
    ));
    assert_eq!(failed_checkpoints(&manager), 1);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(260), at(t0, 260), false)
            .is_none(),
        "no try within the interval"
    );
    // The interval, with no update.
    let later = 200 + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(later), at(t0, later), false)
            .is_some()
    );
    assert_eq!(failed_checkpoints(&manager), 2);
    // Another running revision.
    set(false);
    generation(&manager, "note", note(), later + 10);
    set(true);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(later + 20), at(t0, later + 20), false)
            .is_some()
    );
    assert_eq!(failed_checkpoints(&manager), 3);
    // A hundred updates past the place that failed, and not one fewer.
    let then = later + 30;
    for n in 4..(4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1) {
        update_n(&manager, n, then);
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(then), at(t0, then), false);
    }
    assert_eq!(
        failed_checkpoints(&manager),
        3,
        "ninety-nine updates add no try"
    );
    update_n(
        &manager,
        4 + CHECKPOINT_RETRY_TRANSACTIONS as usize - 1,
        then,
    );
    manager
        .zones()
        .run_one_due_checkpoint(UnixSeconds::new(then), at(t0, then), false);
    assert_eq!(failed_checkpoints(&manager), 4, "the hundredth adds one");
}

/// Another journal at the place of a failed checkpoint counts as grown, and a zone that a
/// generation deletes is no longer due and no longer failed.
#[test]
fn another_journal_retries_at_once_and_a_deleted_zone_is_no_longer_due() {
    let (_dir, manager, _live) = serving();
    let place = |journal: u8, sequence: u64| state::JournalPlace {
        journal: [journal; 16],
        sequence,
    };
    manager.checkpoints.lock().unwrap().failed.insert(
        example_test(),
        crate::command::zone_files::checkpoint::Failed {
            place: place(1, 50),
            at: std::time::Instant::now(),
            revision: manager.generations.current().unwrap().map(Revision::value),
            step: CHECKPOINT_RETRY_TRANSACTIONS,
        },
    );
    manager.note_due(&example_test(), place(1, 60), std::time::Instant::now());
    assert!(
        !due(&manager),
        "the same journal, not grown, the same revision"
    );
    manager.note_due(&example_test(), place(2, 1), std::time::Instant::now());
    assert!(due(&manager), "another journal counts as grown");

    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        300,
    );
    let checkpoints = manager.checkpoints.lock().unwrap();
    assert!(checkpoints.due.is_empty() && checkpoints.failed.is_empty());
}

/// The replays and the builds of the checkpoints of this thread, from zero.
fn checkpoint_counts_from_zero() {
    crate::command::zone_files::checkpoint::CHECKPOINT_REPLAYS.with(|replays| replays.set(0));
    crate::command::zone_files::checkpoint::CHECKPOINT_BUILDS.with(|builds| builds.set(0));
}

/// The replays of the checkpoints of this thread since [`checkpoint_counts_from_zero`].
fn checkpoint_replays() -> usize {
    crate::command::zone_files::checkpoint::CHECKPOINT_REPLAYS.with(std::cell::Cell::get)
}

/// Delete the journal of `dir`, start again, and say whether the zone serves `labels`. The
/// files of a checkpoint hold every transaction that the ledger knows, so the zone serves them
/// with no journal.
fn files_serve(dir: &tempfile::TempDir, labels: &[&str]) -> bool {
    std::fs::remove_file(journal(dir)).unwrap();
    let (_manager, live, replayed) = restarted(dir);
    replayed.stopped.is_empty() && labels.iter().all(|label| serves(&live, label))
}

/// A checkpoint whose head proves the zone served takes that zone, with no replay of its
/// journal, and its file holds the updates.
#[test]
fn a_checkpoint_at_the_head_takes_the_zone_served() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "no replay");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A head of an earlier revision proves nothing of the zone served: a generation checked
/// against its files alone serves the zone without its updates. The checkpoint replays the
/// journal, and its file holds the updates.
#[test]
fn a_checkpoint_under_a_head_of_an_earlier_revision_replays() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    generation_of_files(&manager, "note", note(), 210);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 1);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A head whose digest is not the digest of the journal proves nothing: the checkpoint does not
/// take the zone served, and replays the journal. Its reading then finds the journal unlike
/// what this process wrote, so the checkpoint is refused, stops the zone, and no file takes the
/// octets of that journal. The first build wrote them into `records.zone`. The words say that
/// this process stops the zone until a start reads the journal again, and never what the next
/// start does. With the journal kept, a start reads it by its own rules, and serves both
/// updates.
#[test]
fn a_head_whose_history_differs_is_not_taken() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("the updates leave a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [9; 32],
            revision,
            header_base,
        },
    );
    checkpoint_counts_from_zero();
    let refused = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains(
            "zone example-test takes no checkpoint: this process stops it for its journal \
             until a start of the server reads the journal again: the journal differs from \
             what this process wrote: the file holds another history up to transaction 2"
        ),
        "{refused}"
    );
    assert!(!refused.contains("next start"), "{refused}");
    assert_eq!(checkpoint_replays(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "h0") && serves(&live, "h1"));
}

/// A checkpoint builds its files once: the staging of its command takes the build that it
/// checked.
#[test]
fn a_checkpoint_builds_its_files_once() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(
        crate::command::zone_files::checkpoint::CHECKPOINT_BUILDS.with(std::cell::Cell::get),
        1
    );
}

/// A checkpoint whose staging panics before it takes the build leaves no build behind for a
/// later command.
#[test]
fn a_checkpoint_that_panics_keeps_no_build() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    crate::command::zone_files::checkpoint::PANIC_BEFORE_STAGING.with(|panic| panic.set(true));
    let checkpointed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
    }));
    assert!(checkpointed.is_err());
    assert!(manager.checkpoints.lock().unwrap().prepared.is_none());
}

/// The checkpoint of a tick takes the zone served too.
#[test]
fn a_checkpoint_of_a_tick_takes_the_zone_served() {
    let (dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    checkpoint_counts_from_zero();
    let ran = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(300),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ran, Some((_, Ok(crate::command::Checkpointed::Made(_))))),
        "{ran:?}"
    );
    assert_eq!(checkpoint_replays(), 0);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A generation whose check replays the zone moves its head to the new revision, and a start
/// does the same, so a checkpoint after either takes the zone served.
#[test]
fn a_head_from_a_generation_or_a_start_is_taken() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    generation(&manager, "note", note(), 210);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "after a generation");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));

    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 0, "after a start");
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// A live snapshot of another revision than the one running proves nothing of the zone it
/// serves, though the head of the zone is at the running revision.
#[test]
fn a_live_snapshot_of_another_revision_is_not_taken() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let mut other = (*live.snapshot()).clone();
    other.revision = Revision::new(other.revision.value() + 100);
    live.publish(other);
    checkpoint_counts_from_zero();
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert_eq!(checkpoint_replays(), 1);
    drop(manager);
    assert!(files_serve(&dir, &["h0", "h1"]));
}

/// Move the head `At` of `example-test` to the end of its journal as the file holds it, as a
/// writer of this process does after its append, for a test whose frames [`append_marks`]
/// wrote. A head left behind them reads as a journal that another process changed.
#[cfg(debug_assertions)]
fn head_to_the_file(dir: &tempfile::TempDir, manager: &ConfigManager) {
    let reading = zone::journal::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    let Some(Head::At { revision, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    let (last, _) = reading.transactions.last().unwrap();
    manager.set_head(
        &example_test(),
        Head::At {
            place: JournalPlace {
                journal: reading.header.id.octets(),
                sequence: last.sequence,
            },
            history: history_of(
                &zone::journal::outline(&std::fs::read(journal(dir)).unwrap()).unwrap(),
            ),
            revision,
            header_base: reading.header.base,
        },
    );
}

/// A record turned off in the journal of a zone is off where the zone is served: after the
/// check of a generation, after a start, and in the `records.zone` that a checkpoint writes,
/// as an `;off` line. A record turned on again is served, and its line is a record again.
#[cfg(debug_assertions)]
#[test]
fn a_record_turned_off_in_the_journal_is_off_after_the_checkpoint() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let owner = dns_proto::Name::from_text("h0.example.test").unwrap();
    let served = example_served(&live);
    let h0 = served
        .holds()
        .find(|record| record.name == owner)
        .unwrap()
        .clone();
    let turn = |zone: &zone::Zone, sequence: u64, turning_off: bool| {
        let before = zone
            .holds()
            .find(|record| record.record_type() == dns_proto::RecordType::SOA)
            .unwrap()
            .clone();
        let mut after = before.clone();
        if let dns_proto::RData::Soa(soa) = &mut after.rdata {
            soa.serial = soa.serial.plus(1);
        }
        let serial = zone.soa().serial;
        let change = match turning_off {
            true => {
                let mut change = zone::Change::default();
                change.removed = vec![before, h0.clone()];
                change.added = vec![after];
                change.off_added = vec![h0.clone()];
                change
            }
            false => {
                let mut change = zone::Change::default();
                change.removed = vec![before];
                change.added = vec![after, h0.clone()];
                change.off_removed = vec![h0.clone()];
                change
            }
        };
        Transaction::change(
            sequence,
            (serial, serial.plus(1)),
            1_791_374_500,
            [8; 16],
            &change,
        )
        .unwrap()
    };
    append_marks(&dir, &manager, &[turn(&served, 2, true)]);
    head_to_the_file(&dir, &manager);
    generation(&manager, "note", note(), 210);
    let off = example_served(&live);
    assert!(!serves(&live, "h0"));
    assert_eq!(off.turned_off(), std::slice::from_ref(&h0));
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(!serves(&live, "h0"));
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(text.contains(";off h0 "), "{text}");

    append_marks(&dir, &manager, &[turn(&example_served(&live), 3, false)]);
    head_to_the_file(&dir, &manager);
    generation(
        &manager,
        "note-again",
        crate::command::tests::replace("notes/a.md", "y\n"),
        310,
    );
    assert!(serves(&live, "h0"));
    assert!(example_served(&live).turned_off().is_empty());
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(320),
    ));
    let files = manager.files_of(applied.revision).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    let text = String::from_utf8_lossy(text);
    assert!(!text.contains(";off"), "{text}");
    assert!(text.contains("h0 "), "{text}");
}

/// A zone with no update policy whose journal holds changes past the base of the running
/// generation takes no hand edit, and the refusal names the five minutes and the freeze. After
/// a checkpoint, the same edit passes. A journal that does not read refuses the edit with its
/// reason.
#[test]
fn a_hand_edit_in_the_quiet_minutes_is_refused() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    // The policy goes, and the change waits in the journal for the quiet checkpoint.
    generation(
        &manager,
        "static",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
        210,
    );
    let edit = |name: &str| {
        let text = std::fs::read_to_string(root_records(&dir)).unwrap();
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{text}{name} IN A 192.0.2.83\n"),
        )
    };
    let text = refused_edit(&manager, "early", edit("early"));
    assert!(
        text.contains("five minutes")
            && text.contains("freeze the zone first: tadoru zone freeze example-test"),
        "{text}"
    );
    manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(220),
        )
        .unwrap();
    generation(&manager, "late", edit("late"), 230);

    // A journal that does not read says nothing of what its zone holds.
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    let text = refused_edit(&manager, "unread", edit("unread"));
    assert!(text.contains("its journal does not read"), "{text}");
}

/// A listed zone with no anchor takes no trigger, at the start or after: it is checkpointed by
/// hand. A listed zone with the anchor of a remake under its revision takes updates, and keeps
/// its trigger. The gauge `dns_journal_transactions` counts the second and not the first.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_takes_a_trigger_only_with_an_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut made =
        Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    for sequence in 1..=3 {
        made.append(&Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: [5; 16],
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    }
    drop(made);
    // The ledger loses the table of the highest places, as a rename loses it, and gets it
    // back at the drop.
    let lost = manager.control.lose_table_for_tests("journal_highest");
    generation_of_files(&manager, "note", note(), 250);
    drop(lost);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running.value()).1, "the zone is listed");
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        crate::set_checkpoint_limits_for_tests(manager, 2, u64::MAX)
    });
    assert!(!due(&manager), "a listed zone with no anchor");
    assert_eq!(
        manager.zones().journal_transactions().get(&example_test()),
        Some(&crate::JournalCount::Unknown),
        "a listed zone with no anchor has no base to count from"
    );
    drop(manager);

    // A remake under the revision that lists the zone.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"]);
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        crate::set_checkpoint_limits_for_tests(manager, 2, u64::MAX)
    });
    for n in 1..4 {
        update_n(&manager, n, 400);
    }
    assert!(due(&manager), "a listed zone with the anchor of a remake");
    assert_eq!(
        manager.zones().journal_transactions().get(&example_test()),
        Some(&crate::JournalCount::Count(3)),
        "a listed zone with the anchor of a remake counts from it"
    );
}

/// A tick that checkpointed `example-test`, and left its marks with the base at the head.
fn quiet_ran(
    manager: &ConfigManager,
    ran: Option<(
        zone::ZoneId,
        Result<crate::command::Checkpointed, crate::CommandError>,
    )>,
) {
    assert!(
        matches!(&ran, Some((zone, Ok(crate::command::Checkpointed::Made(_)))) if *zone == example_test()),
        "{ran:?}"
    );
    let (marks, _) = running_record(manager);
    let marks = marks
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(marks.base, marks.head);
}

/// The moment from which `example-test` is due.
fn ready_of(manager: &ConfigManager) -> std::time::Instant {
    manager.checkpoints.lock().unwrap().due[&example_test()].since
}

/// A generation that takes away the policy while transactions wait makes the zone quiet. It
/// is checkpointed five minutes after its last change, which can be before the generation,
/// and not sooner. A change made long ago is due at once. The wall clock is fixed, and the
/// monotonic moments are read around the generation, so a slow machine does not move them.
#[test]
fn a_zone_without_a_policy_is_checkpointed_five_minutes_after_its_last_change() {
    let second = std::time::Duration::from_secs(1);
    let (_dir, manager, live) = serving();
    manager.set_wall_clock_for_tests(|| 260);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    assert!(!due(&manager), "a zone with a policy");
    let before = std::time::Instant::now();
    without_policy(&manager, 260);
    let after = std::time::Instant::now();
    assert!(running_record(&manager).1.is_empty(), "marked, not listed");
    let ready = ready_of(&manager);
    let four = std::time::Duration::from_secs(240);
    assert!(
        before + four <= ready && ready <= after + four,
        "five minutes after the change, one minute before the generation"
    );
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(499), ready - second, false)
            .is_none(),
        "not sooner"
    );
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(500), ready, false),
    );
    assert!(serves(&live, "h1") && !due(&manager));

    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    let before = std::time::Instant::now();
    without_policy(&manager, 1_200);
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    assert!(before <= ready && ready <= after, "due at once");
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(1_210), after, false),
    );
}

/// A quiet checkpoint survives a restart. A start within five minutes of the last change
/// notes the zone with the time that remains, read from the time of the change, on a wall
/// clock that the test fixes.
#[test]
fn a_quiet_checkpoint_survives_a_restart() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 210);
    drop(manager);
    let before = std::time::Instant::now();
    let (manager, _live, _replayed) =
        restarted_with(&dir, |manager| manager.set_wall_clock_for_tests(|| 320));
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    let three = std::time::Duration::from_secs(180);
    assert!(
        before + three <= ready && ready <= after + three,
        "three minutes remain"
    );
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(
                UnixSeconds::new(499),
                ready - std::time::Duration::from_secs(1),
                false
            )
            .is_none()
    );
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(500), ready, false),
    );
}

/// A zone that keeps its policy takes no quiet checkpoint, after a generation, at the start or
/// at a tick. A zone noted quiet that a policy covers again loses its entry.
#[test]
fn a_zone_with_a_policy_takes_no_quiet_checkpoint() {
    let t0 = std::time::Instant::now();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    generation(&manager, "note", note(), 210);
    assert!(!due(&manager), "after a generation");
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    assert!(!due(&manager), "at the start");
    let place = manager.journal_head(&example_test()).unwrap();
    let place = state::JournalPlace {
        journal: place.journal,
        sequence: place.sequence,
    };
    manager.note_quiet(&example_test(), place, at(t0, 0));
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(2_000), at(t0, 2_000), false)
            .is_none()
    );
    assert!(!due(&manager), "the entry is gone");
}

/// A newer change moves the moment of a quiet zone later, and an older one does not move it
/// back. A zone due past a limit stays due as it is.
#[test]
fn a_newer_change_moves_the_quiet_moment_and_a_limit_stays() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 200);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    let first = ready_of(&manager);
    manager.note_quiet(&example_test(), place, at(t0, 200));
    assert_eq!(ready_of(&manager), first, "the same place stays as it is");
    // A change past the place, as a producer of quiet changes notes it.
    let moved = state::JournalPlace {
        sequence: place.sequence + 1,
        ..place
    };
    manager.note_quiet(&example_test(), moved, at(t0, 200));
    assert_eq!(ready_of(&manager), at(t0, 500), "the newer change");
    manager.note_quiet(
        &example_test(),
        state::JournalPlace {
            sequence: place.sequence + 2,
            ..place
        },
        at(t0, 100),
    );
    assert_eq!(ready_of(&manager), at(t0, 500), "an older change");
    let tick = |seconds| {
        manager
            .zones()
            .run_one_due_checkpoint(seconds, at(t0, seconds.value()), false)
    };
    assert!(tick(UnixSeconds::new(450)).is_none());
    quiet_ran(&manager, tick(UnixSeconds::new(510)));

    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    manager.note_quiet(&example_test(), place, at(t0, 1_000));
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 100), false)
            .is_some(),
        "due past a limit"
    );
}

/// A listed zone with no anchor takes no quiet checkpoint, after the generation that lists it
/// or at the start. A listed zone with the anchor of a remake takes one.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_is_quiet_only_with_an_anchor() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut made =
        Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    made.append(&Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: Serial::new(1),
        serial_after: Serial::new(2),
        time: 1,
        command: [5; 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    drop(made);
    // The ledger loses the table of the highest places, as a rename loses it, and gets it
    // back at the drop.
    let lost = manager.control.lose_table_for_tests("journal_highest");
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    without_policy(&manager, 250);
    drop(lost);
    let running = manager.generations.current().unwrap().unwrap();
    assert!(marks_at(&manager, running.value()).1, "the zone is listed");
    assert!(!due(&manager), "after the generation");
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    assert!(!due(&manager), "at the start");
    drop(manager);

    // A remake under the revision that lists the zone. No generation leaves such a zone
    // listed with no policy: the one that takes the policy away marks the zone. So the start
    // scan is asked directly, as it asks for a zone without a policy, to show that the anchor
    // lets a listed zone through to its quiet reading.
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let RemakeDecision::Remake(_) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a listed zone takes a remake");
    };
    let (manager, _live, _replayed) = restarted(&dir);
    update_n(&manager, 1, 400);
    assert_eq!(running_record(&manager).1, ["example-test"], "still listed");
    assert!(!due(&manager), "a zone with a policy");
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running.value(), &[(example_test(), false)]);
    let why = manager.checkpoints.lock().unwrap().due[&example_test()].why;
    assert_eq!(
        why,
        crate::command::zone_files::checkpoint::Why::Quiet,
        "a listed zone with the anchor of a remake"
    );
}

/// A quiet zone gives way to waiting updates up to the bound, as a zone past a limit does.
/// Its failure is kept, and a note of the same place within the hour does not bring it back.
#[test]
fn a_quiet_zone_gives_way_and_fails_as_a_zone_past_a_limit() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live, fail) = failing();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(1_300), at(t0, 100), true)
            .is_none(),
        "updates wait"
    );
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let bound = 100 + i64::try_from(CHECKPOINT_WAIT_SECONDS).unwrap();
    assert!(matches!(
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(1_200 + bound),
            at(t0, bound),
            true
        ),
        Some((_, Err(_)))
    ));
    assert_eq!(failed_checkpoints(&manager), 1);
    let place = manager.checkpoints.lock().unwrap().failed[&example_test()].place;
    manager.note_quiet(&example_test(), place, at(t0, bound + 60));
    assert!(!due(&manager), "the same place within the hour");
    let later = bound + i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    assert!(matches!(
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(1_200 + later),
            at(t0, later),
            false
        ),
        Some((_, Err(_)))
    ));
    assert_eq!(
        failed_checkpoints(&manager),
        2,
        "tried again after the hour"
    );
}

/// Only a generation that takes the policy away notes a zone quiet. A ripe quiet entry keeps
/// its moment through a note at the same place and an unrelated generation, so the bound of
/// its wait does not move: a busy tick at that bound runs it.
#[test]
fn an_unrelated_generation_leaves_a_quiet_entry_as_it_is() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let first = ready_of(&manager);
    let place = manager.checkpoints.lock().unwrap().due[&example_test()].place;
    manager.note_quiet(&example_test(), place, std::time::Instant::now());
    generation(&manager, "note", note(), 1_300);
    assert_eq!(ready_of(&manager), first);
    let bound = first + std::time::Duration::from_secs(CHECKPOINT_WAIT_SECONDS);
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(2_000), bound, true),
    );

    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    generation(&manager, "note", note(), 1_300);
    assert!(!due(&manager), "a generation that took no policy away");
}

/// A checkpoint by hand drops the entry that it reached. After a later change and a
/// generation that takes the policy away, nothing runs before five minutes after that change,
/// even where a stale entry is due now: the tick reads the moment again and puts it back.
#[test]
fn a_quiet_zone_runs_five_minutes_after_a_change_past_a_checkpoint_by_hand() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 330);
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    assert!(due(&manager));
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(250)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    assert!(!due(&manager), "the checkpoint by hand drops its entry");
    crate::set_checkpoint_limits_for_tests(&manager, u64::MAX, u64::MAX);
    update_n(&manager, 2, 300);
    let before = std::time::Instant::now();
    without_policy(&manager, 330);
    let after = std::time::Instant::now();
    let ready = ready_of(&manager);
    let left = std::time::Duration::from_secs(270);
    assert!(before + left <= ready && ready <= after + left);
    // A stale entry, due now.
    crate::note_due_for_tests(&manager, &example_test());
    let second = std::time::Duration::from_secs(1);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(599), ready - second, false)
            .is_none(),
        "one second before five minutes after the change"
    );
    assert_eq!(
        manager.checkpoints.lock().unwrap().due[&example_test()].why,
        crate::command::zone_files::checkpoint::Why::Quiet,
        "put back"
    );
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(600), ready, false),
    );
}

/// A scan that cannot read a journal that is there notes its zone due now. The tick that
/// still cannot read it fails into the rules of a retry, and the one after the hour, which
/// reads it, checkpoints the zone.
#[test]
fn a_journal_that_does_not_read_at_the_scan_is_read_again_at_the_tick() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let path = journal(&dir);
    let away = path.with_extension("away");
    std::fs::rename(&path, &away).unwrap();
    std::fs::create_dir(&path).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running.value(), &[(example_test(), false)]);
    assert!(due(&manager), "due now");
    let t0 = std::time::Instant::now();
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(2_000), t0, false),
        Some((_, Err(_)))
    ));
    assert!(
        manager
            .checkpoints
            .lock()
            .unwrap()
            .failed
            .contains_key(&example_test())
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&away, &path).unwrap();
    let later = i64::try_from(CHECKPOINT_RETRY_SECONDS).unwrap();
    quiet_ran(
        &manager,
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(2_000 + later),
            at(t0, later),
            false,
        ),
    );
}

/// Make the directory of the journal of `example-test` a file, so neither the journal nor its
/// metadata reads, and give a closure that puts the directory back.
fn journal_unreadable(dir: &tempfile::TempDir) -> impl FnOnce() {
    let directory = journal(dir).parent().unwrap().to_path_buf();
    let away = directory.with_extension("away");
    std::fs::rename(&directory, &away).unwrap();
    std::fs::write(&directory, b"not a directory").unwrap();
    move || {
        std::fs::remove_file(&directory).unwrap();
        std::fs::rename(&away, &directory).unwrap();
    }
}

/// A quiet entry that is ripe at the place it was noted runs, though the wall clock of the
/// tick stepped back before the change: the tick keeps the moment it stored.
#[test]
fn a_ripe_quiet_entry_runs_after_the_clock_steps_back() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let after = std::time::Instant::now();
    quiet_ran(
        &manager,
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(100), after, false),
    );
}

/// A scan whose journal and its metadata do not read, here because the directory of the
/// journal is a file, notes the zone due now. Only a journal that is cleanly not there is
/// passed over.
#[test]
fn a_journal_whose_metadata_does_not_read_is_noted_due() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let restore = journal_unreadable(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running.value(), &[(example_test(), false)]);
    restore();
    assert!(due(&manager));
}

/// A tick whose checkpoint fails books the place that the journal holds under the lock, not
/// the empty place of a note that could not read it. So a note at that place within the hour
/// leaves the zone failed and not due.
#[test]
fn a_failed_tick_books_the_place_that_the_journal_holds() {
    let (dir, manager, _live, fail) = failing();
    manager.set_wall_clock_for_tests(|| 1_200);
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    manager.checkpoints.lock().unwrap().due.clear();
    let restore = journal_unreadable(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    manager.note_due_at_start(running.value(), &[(example_test(), false)]);
    restore();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let t0 = std::time::Instant::now();
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(1_300), t0, false),
        Some((_, Err(_)))
    ));
    let head = manager.journal_head(&example_test()).unwrap();
    let place = state::JournalPlace {
        journal: head.journal,
        sequence: head.sequence,
    };
    assert_eq!(
        manager.checkpoints.lock().unwrap().failed[&example_test()].place,
        place
    );
    manager.note_due(&example_test(), place, at(t0, 60));
    assert!(!due(&manager), "the same place within the hour");
}

/// A stale entry that is due before a ripe one is dropped, and the same tick runs the ripe one.
#[test]
fn a_stale_entry_ahead_of_a_ripe_one_leaves_the_tick_to_it() {
    let (_dir, manager, _live) = serving();
    manager.set_wall_clock_for_tests(|| 1_200);
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let meta = ZONE_META.replace("example.test", "other.test");
    let records = ZONE_RECORDS.replace("example.test", "other.test");
    generation(
        &manager,
        "other",
        Payload::Batch(vec![
            files("zone.toml", &meta),
            files("records.zone", &records),
        ]),
        150,
    );
    // `other-test` holds one update under its policy, below every limit.
    let other = zone::ZoneId::new("other-test").unwrap();
    let mut change = command("o0", other_update(1));
    if let Payload::ZoneUpdate { zone, .. } = &mut change.payload {
        *zone = other.clone();
    }
    change.origin = ChangeOrigin::DynamicUpdate {
        zone: "other-test".into(),
    };
    manager
        .zones()
        .submit_update(change, UnixSeconds::new(200))
        .unwrap();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    let ripe = ready_of(&manager);
    manager.checkpoints.lock().unwrap().due.insert(
        other.clone(),
        crate::command::zone_files::checkpoint::Due {
            place: state::JournalPlace {
                journal: [0; 16],
                sequence: 0,
            },
            since: ripe.checked_sub(std::time::Duration::from_secs(1)).unwrap(),
            why: crate::command::zone_files::checkpoint::Why::Limit,
        },
    );
    quiet_ran(
        &manager,
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(1_300),
            std::time::Instant::now(),
            false,
        ),
    );
    assert!(!manager.checkpoints.lock().unwrap().due.contains_key(&other));
}

/// A zone that this process stopped takes no quiet entry after a generation that takes its
/// policy away.
#[test]
fn a_stopped_zone_takes_no_quiet_entry() {
    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    without_policy(&manager, 1_200);
    assert!(!due(&manager));
}

/// A journal made again past a real checkpoint reads as lost past the floor of the remake. The
/// updates after the checkpoint of a deleted journal are gone, the remade journal takes the
/// next update, and once that journal is deleted too, the start stops the zone again.
#[test]
fn a_remade_journal_past_a_real_checkpoint_is_lost_past_its_floor() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager.zones().checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(210)
        ),
        Ok(crate::command::Checkpointed::Made(_))
    ));
    update_n(&manager, 1, 220);
    update_n(&manager, 2, 230);
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "lost past the checkpoint");
    let RemakeDecision::Remake(remake) = remake_lost(&dir, "remake-1", 5) else {
        panic!("a lost journal takes a remake");
    };
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "h0") && !serves(&live, "h1"));
    update_n(&manager, 3, 600);
    assert!(serves(&live, "h3"));
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(
        replayed.stopped.len(),
        1,
        "the remade journal is lost past its floor"
    );
}

/// A checkpoint of the tick after updates, then generations that change another zone alone:
/// the files of the checkpoint hold every transaction, so the next update is taken, and the
/// states do not name the zone at its files. A later update past the checkpoint, then a
/// generation of its files alone, names it again. Found on a server whose health named a zone
/// at its files that then took the next change of records.
#[test]
fn a_checkpoint_then_another_zones_generation_leaves_the_zone_taking_updates() {
    let (_dir, manager, live) = serving();
    add_other(&manager);
    // Past one transaction the zone is due, so the tick checkpoints it, as on the server.
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    let ran = manager.zones().run_one_due_checkpoint(
        UnixSeconds::new(210),
        std::time::Instant::now(),
        false,
    );
    assert!(
        matches!(&ran, Some((zone, Ok(crate::command::Checkpointed::Made(_)))) if *zone == example_test()),
        "{ran:?}"
    );
    let other_meta = |on: bool| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/other-test/zone.toml"),
        content: format!("enabled = {on}\n{}", meta("other.test")),
    };
    generation(&manager, "off", other_meta(false), 250);
    generation(&manager, "on", other_meta(true), 260);
    let states = manager.zones().zone_states(&live.snapshot());
    assert!(states.is_empty(), "{states:?}");
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(300))
        .unwrap();
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    // Past the checkpoint, a generation of the files alone lacks u3, so it names the zone.
    generation_of_files(&manager, "note", note(), 310);
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(
        states[0].2.contains("a change of the configuration served"),
        "{}",
        states[0].2
    );
}

/// How long a checkpoint through `crate::ZonesHandle::checkpoint` takes on the zones of
/// [`Million`], for the benchmarks. A checkpoint holds the lock of the
/// applier while it writes the zone and makes a revision of the whole set, so an update waits
/// behind it as long as it runs. Ignored, for the reason of [`Million`]:
/// `cargo test --release -p config --lib -- --ignored --nocapture measure_a_checkpoint`.
///
/// The first checkpoint takes a journal of `GROWN` transactions. Each of the next `CHECKPOINTS`
/// takes the one update before it. Then the first update after them, which binds the zone to
/// the revision of the checkpoint. The journal is checked before each checkpoint.
#[cfg(debug_assertions)]
#[test]
#[ignore]
fn measure_a_checkpoint() {
    /// The transactions in the journal for the first checkpoint.
    const GROWN: usize = 100;
    /// How many checkpoints come after the first, each after one update.
    const CHECKPOINTS: usize = 3;

    let started = std::time::Instant::now();
    let mut million = Million::new();
    let id0 = Million::id();
    for step in 1..GROWN {
        million.apply(&format!("move-{step}"), Million::moved(step, step));
    }
    let checkpoint = |million: &mut Million| {
        let now = million.tick();
        let (took, done) = timed(|| {
            million.manager.zones().checkpoint(
                &id0,
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(now),
            )
        });
        let done = done.expect("the checkpoint");
        assert!(
            matches!(done, crate::command::Checkpointed::Made(_)),
            "{done:?}"
        );
        took
    };
    million.journal_holds(GROWN, GROWN);
    let first = checkpoint(&mut million);
    report(
        &format!("checkpoint of zone0, journal of {GROWN}"),
        vec![first],
    );
    let next: Vec<_> = (1..=CHECKPOINTS)
        .map(|run| {
            million.apply(&format!("before-{run}"), Million::moved(GROWN + run, run));
            million.journal_holds(GROWN + run, 1);
            checkpoint(&mut million)
        })
        .collect();
    report("checkpoint of zone0, after one update", next);
    let after = million.apply(
        "after",
        Million::moved(GROWN + CHECKPOINTS + 1, CHECKPOINTS + 1),
    );
    report("submit_update after a checkpoint", vec![after]);
    println!("the whole measurement took {:?}", started.elapsed());
}
