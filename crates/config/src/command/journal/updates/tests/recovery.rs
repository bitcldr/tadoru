//! The recovery and the replay of a start: the commands in a journal, their waits, and the replay
//! of each zone.

use super::*;

/// A replayed set that breaks a rule of a set of zones refuses the generation. An update of
/// `other.test` makes `host` an alias. A generation then adds an MX of `example.test` at that
/// name, which the files of `other.test` do not hold as an alias.
#[test]
fn a_replayed_set_that_breaks_a_rule_of_zones_refuses_the_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    manager
        .zones()
        .submit_update(
            command_other("o1", update_in(OTHER, &alias, b"\x04host")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let records = format!("{ZONE_RECORDS}@ IN MX 10 host.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    let error = manager
        .submit(
            crate::command::tests::command("mx", edit),
            UnixSeconds::new(300),
        )
        .expect_err("the MX names an alias of the replayed zone");
    assert!(error.to_string().contains("set of zones"), "{error}");
}

/// The recovery of a staged revision that a build before this check staged past the room
/// warns and activates, so a start never fails on it.
#[test]
fn the_recovery_of_a_staged_revision_past_the_room_warns_and_activates() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Flip)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command("big", sized_note("big", 4000)),
            UnixSeconds::new(210),
        )
    }));
    assert!(crashed.is_err(), "the crash came");
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    let staged = manager.generations.current().unwrap();
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    manager.recover(UnixSeconds::new(300)).unwrap();
    assert_ne!(manager.generations.current().unwrap(), staged, "activated");
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// A due zone that this process stops fails at the next tick, which reads the running
/// revision before any check. The tick a minute later does not try it again.
#[test]
fn a_stopped_zone_fails_once_and_waits() {
    let t0 = std::time::Instant::now();
    let (_dir, manager, _live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 2, u64::MAX);
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    assert!(matches!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), at(t0, 300), false),
        Some((_, Err(_)))
    ));
    let failed = manager.checkpoints.lock().unwrap().failed[&example_test()];
    assert_eq!(
        failed.revision,
        manager.generations.current().unwrap().map(Revision::value)
    );
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(360), at(t0, 360), false)
            .is_none()
    );
}

/// A journal whose header alone claims to be a cut of the journal of the thaw, which the ledger
/// does not record, keeps the wait: only a path that the ledger records ends it.
#[test]
fn a_link_that_only_the_header_claims_keeps_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let origin = zone::journal::read(&std::fs::read(journal(&dir)).unwrap())
        .unwrap()
        .header
        .id;
    rewrite_journal(
        &dir,
        [0x66; 16],
        Some(zone::journal::Replacement::Cut {
            at: frozen.sequence,
            from: origin,
        }),
        None,
    );
    let manager = stopped(&dir);
    assert!(manager.zones().waiting_thaw().unwrap().is_some());
    let error = manager
        .submit(
            crate::command::tests::command("later", note()),
            UnixSeconds::new(600),
        )
        .expect_err("a header alone keeps the wait");
    assert!(error.to_string().contains("waits for the start"), "{error}");
}

/// A journal of the zone that the ledger records as a cut since the thaw, and that a later
/// recorded journal replaces, is no current journal: put back in place, it keeps the wait.
#[test]
fn a_replaced_journal_put_back_keeps_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let manager = stopped(&dir);
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let origin = reading.header.id.octets();
    let revision = manager.generations.current().unwrap().unwrap();
    let (cut, later) = ([0x77; 16], [0x78; 16]);
    manager
        .control
        .record_replacement(
            cut,
            "example-test",
            reading.header.base,
            reading.header.base_checksum,
            revision,
            state::Replacement::Cut {
                from: origin,
                at: frozen.sequence,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    rewrite_journal(
        &dir,
        cut,
        Some(zone::journal::Replacement::Cut {
            at: frozen.sequence,
            from: reading.header.id,
        }),
        None,
    );
    assert!(
        manager.zones().waiting_thaw().unwrap().is_none(),
        "the cut ends the wait"
    );
    manager
        .control
        .record_replacement(
            later,
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Remake { from: Some(cut) },
            state::FreezeRead::Unread,
        )
        .unwrap();
    assert!(
        manager.zones().waiting_thaw().unwrap().is_some(),
        "the cut put back is no current journal"
    );
}

/// The start replays the journal onto the zone of the generation, so the updates answered
/// before it are served after it, and the next update finds the zone holding its journal.
#[test]
fn the_start_replays_the_journal_and_takes_further_updates() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert!(replayed.cut.is_empty() && replayed.stopped.is_empty());
    assert!(serves(&live, "a") && serves(&live, "b"));
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u3", add("c", 3)), UnixSeconds::new(300))
            .unwrap(),
        UpdateDone::Applied
    );
    assert!(serves(&live, "c"));
}

/// The reconcile of the start can publish a generation before the replay. The replayed snapshot
/// of the start then replaces it, so the answered update is served, and the next update
/// follows it.
#[test]
fn the_start_serves_the_replay_after_a_publish_of_the_reconcile() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, live, replayed) =
        restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"), "the replayed zone, not the files");
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .unwrap();
    assert!(serves(&live, "a") && serves(&live, "b"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(
        serves(&live, "a") && serves(&live, "b"),
        "and again after the next start"
    );
}

/// A reconcile that publishes serves the update of the journal before the replay of the start,
/// with the head of the zone at its revision. Without a reconcile, nothing is published before
/// the replay. The start serves the update either way, and takes the next one.
#[test]
fn a_reconcile_that_publishes_serves_the_journal_before_the_replay() {
    for reconciles in [true, false] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        drop(manager);
        let (manager, live, _replayed) = restarted_with(&dir, |manager| {
            let live = manager.live.as_ref().expect("a live pointer");
            if !reconciles {
                assert_eq!(live.revision(), Live::NOTHING_PUBLISHED);
                return;
            }
            generation(manager, "note", note(), 250);
            assert!(serves(live, "a"), "the reconcile serves the journal");
            let head = manager.head(&example_test());
            let revision = live.revision();
            assert!(
                matches!(head, Some(Head::At { revision: at, .. }) if at == revision),
                "{head:?}"
            );
        });
        assert!(serves(&live, "a"), "{reconciles}");
        let outcome = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300));
        assert_eq!(outcome.unwrap(), UpdateDone::Applied, "{reconciles}");
    }
}

/// The replay starts past the base of the marks: a zone that holds the transaction at the base
/// replays the ones after it alone.
#[test]
fn the_replay_starts_past_the_base_of_the_marks() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let after_one = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .unwrap();
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let id = reading.header.id.octets();
    let at = |n: usize| crate::generation::JournalMark {
        journal: id,
        sequence: reading.transactions[n].0.sequence,
        checksum: reading.transactions[n].1,
    };
    let marks = crate::generation::ZoneMarks {
        zone: "example-test".into(),
        base: at(0),
        head: at(1),
    };
    let zones_dir = dir.path().join("state").join(crate::ZONES_DIR);
    let running = manager.generations.current().unwrap().unwrap();
    let one = manager
        .replay_one(
            &zones_dir,
            &after_one,
            ZoneRecord {
                marks: Some(&marks),
                ..ZoneRecord::default()
            },
            running.value(),
            ReadFor::Start,
        )
        .unwrap();
    assert_eq!(one.count, 1);
    let (zone, _) = one.replayed.unwrap();
    let b = dns_proto::Name::from_text("b.example.test").unwrap();
    assert!(zone.holds().any(|record| record.name == b));
}

/// A command left at `received` with no revision names its zones, or every zone where it
/// names none.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_command_names_its_zones() {
    let (_dir, manager, _live) = serving();
    let other = zone::ZoneId::new("other-test").unwrap();
    assert!(!manager.waiting_names(&example_test()));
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
    assert!(manager.waiting_names(&example_test()));
    assert!(!manager.waiting_names(&other));
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM command_zones", [])
        .unwrap();
    assert!(
        manager.waiting_names(&other),
        "a command that names no zone"
    );
}

/// A remade journal that carries a frame replays it from its floor, the base of the remake.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_replays_its_frames_from_its_floor() {
    // The remake carries the one transaction of the journal before it, which adds `a` onto
    // the files that the generation holds.
    let (dir, _, _ledger) = remade(true, |zones, header, old| {
        let (transaction, _) = zone::journal::read(old).unwrap().transactions.remove(0);
        let mut journal = Journal::create(zones, header).unwrap();
        journal.append(&transaction).unwrap();
    });
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a"), "the frame of the remake was replayed");
}

/// Two zones replayed together: `example.test` adds an MX at `mail.other.test`, which an
/// update of `other.test` made an address first. Checked one zone at a time in the order of
/// the set, the MX names an alias; checked together, both replay and both take updates.
#[test]
fn two_zones_replay_together() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete_alias), UnixSeconds::new(200))
        .unwrap();
    let address = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
        b"\x04mail",
    );
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    manager
        .zones()
        .submit_update(command("e1", update(&mx, b"\x02mx")), UnixSeconds::new(202))
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed.len(), 2, "{:?}", replayed.replayed);
    manager
        .zones()
        .submit_update(command("e2", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o3", more), UnixSeconds::new(301))
        .unwrap();
}

/// A replay onto a stopped zone is a defect of this build, and no stop for the journal. Any
/// other transaction that does not replay stops the zone for its journal, or fails where the
/// chain of the zone could not be read.
#[test]
fn a_replay_onto_a_stopped_zone_is_no_stop_for_the_journal() {
    let stopped = zone::ReplayError::Stopped {
        apex: dns_proto::Name::from_text("example.test").unwrap(),
        reason: "damaged".into(),
    };
    assert!(matches!(Stop::of_replay(&stopped, false), Stop::Failed(_)));
    let other = zone::ReplayError::TimedSoa { sequence: 1 };
    assert!(matches!(Stop::of_replay(&other, false), Stop::Journal(_)));
    assert!(matches!(Stop::of_replay(&other, true), Stop::Failed(_)));
}

/// A damaged zone whose files break a rule with the replay of another zone refuses nothing.
/// An update of `other.test` turns `mail` from an alias into an address, and an MX of
/// `example.test` names it. Then the journal of `other.test` is damaged. The start stops
/// `other.test`, keeps the replay of `example.test`, and a generation is not refused.
#[test]
fn a_damaged_zone_whose_files_break_a_rule_with_a_replay_refuses_nothing() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete_alias), UnixSeconds::new(200))
        .unwrap();
    let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
    let address = update_in(OTHER, &address, b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    manager
        .zones()
        .submit_update(command("e1", mx_at_other_mail()), UnixSeconds::new(202))
        .unwrap();
    drop(manager);
    damage_other(&dir);
    let (manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
    generation(&manager, "note", note(), 400);
}

/// The check of an update reads a zone held stopped whose journal replays with its replay, as
/// the check of a generation reads it. The journal of `other.test` adds the alias `alias`, and
/// its last frame is damaged, so the start stops the zone. A cut keeps the frames before the
/// damage, and the zone stays stopped in this process. An MX of `example.test` at
/// `alias.other.test` is then refused, and a generation after it is not. An update that names
/// no host of the zone passes.
#[test]
fn an_update_reads_a_zone_held_stopped_with_its_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let address = |last| vec![0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    for (name, rest, owner) in [
        ("o1", alias, &b"\x05alias"[..]),
        ("o2", address(26), b"\x04more"),
        ("o3", address(27), b"\x04more"),
    ] {
        let change = update_in(OTHER, &rest, owner);
        manager
            .zones()
            .submit_update(command_other(name, change), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    damage_other(&dir);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&other_test(), Some(2))
        .unwrap()
    else {
        panic!("a cut is decided");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut other-test",
        now: UnixSeconds::new(300),
    };
    manager.stopped().make_cut(cut, &journal_command).unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 20, 0, 10];
    mx.extend_from_slice(b"\x05alias");
    mx.extend_from_slice(OTHER);
    let outcome = manager
        .zones()
        .submit_update(command("e1", update(&mx, b"\x02mx")), UnixSeconds::new(400));
    let error = outcome.expect_err("an MX at an alias of the replay");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    generation(&manager, "note", note(), 500);
    let outcome = manager
        .zones()
        .submit_update(command("e2", add("a", 1)), UnixSeconds::new(600));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    let snapshot = live.load();
    let other = snapshot
        .zones
        .iter()
        .find(|zone| *zone.id() == other_test());
    assert!(other.is_some_and(|zone| zone.stopped().is_some()));
}

/// The MX of `example.test` at `target.other.test`.
fn mx_at_other(target: &[u8]) -> Update<'static> {
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0];
    mx.push(u8::try_from(2 + target.len() + OTHER.len()).unwrap());
    mx.extend_from_slice(&[0, 10]);
    mx.extend_from_slice(target);
    mx.extend_from_slice(OTHER);
    update(&mx, b"\x02mx")
}

/// The check of an update reads a zone whose head is `Unsettled` with its replay. The journal
/// of `other.test` holds the alias `alias`, which the zone served lacks. An MX of
/// `example.test` at `alias.other.test` is refused. An MX at the address `ns.other.test`
/// passes, and `other.test` serves the copy it served. A generation after both is not refused.
#[test]
fn an_update_reads_an_unsettled_zone_with_its_replay() {
    let (_dir, manager, live) = unsettled_alias();
    let outcome = manager.zones().submit_update(
        command("e1", mx_at_other(b"\x05alias")),
        UnixSeconds::new(300),
    );
    let error = outcome.expect_err("an MX at an alias of the replay");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(error.to_string().contains("is an alias"), "{error}");
    let outcome = manager
        .zones()
        .submit_update(command("e2", mx_at_other(b"\x02ns")), UnixSeconds::new(400));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
    assert!(holds_new_named(&live, "mx.example.test"));
    assert!(!holds_new_named(&live, "alias.other.test"));
    generation(&manager, "note", note(), 500);
}

/// A refusal that the replay of a held zone gives without the update is none of the
/// update's. The journal of `other.test` deletes its cut `iot`, and a forward under
/// `iot.other.test` then breaks the set with the replay, so a generation is refused. The start
/// holds the zone stopped, and an update of `example.test` applies.
#[test]
fn an_update_passes_where_a_held_replay_alone_breaks_the_set() {
    let (dir, manager, _live) = serving();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                   300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n\
                   iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
    let zone_toml = &meta("other.test");
    let batch = vec![
        files("zone.toml", zone_toml),
        files("records.zone", records),
    ];
    generation(&manager, "add-other", Payload::Batch(batch), 120);
    let delete_cut = update_in(OTHER, &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command_other("o1", delete_cut), UnixSeconds::new(200))
        .unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    let forward = crate::command::tests::replace("server.toml", forward);
    generation_of_files(&manager, "forward", forward, 300);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    manager
        .submit(
            crate::command::tests::command("note", note()),
            UnixSeconds::new(400),
        )
        .expect_err("the replay of other.test breaks the forward");
    let outcome = manager
        .zones()
        .submit_update(command("e1", add("a", 1)), UnixSeconds::new(500));
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// A replay that the passes of the start do not keep counts as stopped for the rules of a set.
/// The journal of `other.test` turns `mail` into an address and deletes its cut `iot`, and an
/// MX of `example.test` names `mail.other.test`. A forward under `iot.other.test` then breaks
/// the replay of `other.test`. The start stops it, and keeps the replay of `example.test`.
#[test]
fn a_replay_that_the_start_does_not_keep_counts_as_stopped() {
    let (dir, manager, _live) = serving();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
        content: content.into(),
    };
    let records = "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                   300)\n\
                   @ IN NS ns.other.test.\nns IN A 192.0.2.2\nmail IN CNAME ns.other.test.\n\
                   iot IN NS ns.iot.other.test.\nns.iot IN A 192.0.2.53\n";
    let zone_toml = &meta("other.test");
    let batch = vec![
        files("zone.toml", zone_toml),
        files("records.zone", records),
    ];
    generation(&manager, "add-other", Payload::Batch(batch), 120);
    let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25];
    for (name, rest, owner) in [
        (
            "o1",
            &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0][..],
            &b"\x04mail"[..],
        ),
        ("o2", &address[..], b"\x04mail"),
        ("o3", &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0][..], b"\x03iot"),
    ] {
        let change = update_in(OTHER, rest, owner);
        manager
            .zones()
            .submit_update(command_other(name, change), UnixSeconds::new(200))
            .unwrap();
    }
    let mx = command("e1", mx_at_other_mail());
    manager
        .zones()
        .submit_update(mx, UnixSeconds::new(202))
        .unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    let forward = crate::command::tests::replace("server.toml", forward);
    generation_of_files(&manager, "forward", forward, 300);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    other_alone_stopped(&replayed);
}

/// Where the replayed set is refused, the zones go in one at a time: the zone that breaks a
/// check is stopped, and a zone that has nothing to do with it keeps its replay.
#[test]
fn a_refused_set_keeps_the_replay_of_an_unrelated_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(200))
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o1", more), UnixSeconds::new(201))
        .unwrap();
    generation_of_files(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        260,
    );
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(other_test(), 1)]);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0, example_test());
    assert!(
        manager.head(&example_test()).is_none(),
        "no head for the stopped zone"
    );
    let again = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
        b"\x05again",
    );
    manager
        .zones()
        .submit_update(command_other("o2", again), UnixSeconds::new(300))
        .unwrap();
}

/// Where two zones each break a check, the pass one zone at a time runs again over the zones it
/// refused. `example.test` needs the replay of `other.test`, which comes later in the order, so
/// the first pass refuses it and the second keeps it. With two zones that break a check,
/// leaving one zone out cannot do it. Only `third.test` and `fourth.test` are stopped.
#[test]
fn a_zone_that_needs_a_later_zone_keeps_its_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    let delete_alias = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    manager
        .zones()
        .submit_update(command_other("o1", delete_alias), UnixSeconds::new(200))
        .unwrap();
    let address = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 25],
        b"\x04mail",
    );
    manager
        .zones()
        .submit_update(command_other("o2", address), UnixSeconds::new(201))
        .unwrap();
    let mut mx = vec![0, 15, 0, 1, 0, 0, 1, 0x2c, 0, 19, 0, 10];
    mx.extend_from_slice(b"\x04mail");
    mx.extend_from_slice(OTHER);
    manager
        .zones()
        .submit_update(command("e1", update(&mx, b"\x02mx")), UnixSeconds::new(202))
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third", "fourth"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
    kept.sort();
    assert_eq!(
        kept,
        [example_test(), other_test()],
        "{:?}",
        replayed.stopped
    );
    let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
    stopped.sort_unstable();
    assert_eq!(stopped, ["fourth-test", "third-test"]);
    assert!(serves(&live, "mx"));
    manager
        .zones()
        .submit_update(command("e2", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o3", more), UnixSeconds::new(301))
        .unwrap();
}

/// The recovery finishes a generation left staged by a crash before the flip. It checks the
/// generation with the journals replayed to the marks that the generation records. So a staged
/// copy of such a forward is activated. Staged with no marks, the zone has no anchor and stays
/// at its files, so the same copy is written off.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_checks_a_staged_generation_with_its_own_marks() {
    for marked in [true, false] {
        let (_dir, manager, _live) = serving();
        forward_at_added_cut(&manager);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let marks = match marked {
            true => crate::generation::Marks {
                zones: record.journals.clone(),
                unmarked: record.unmarked.clone(),
                thaws: Vec::new(),
                moves: Vec::new(),
                catalogs: Default::default(),
            },
            false => crate::generation::Marks::default(),
        };
        let files = manager.current_files(Some(running)).unwrap();
        let Outcome::Recorded(revision) = manager
            .control
            .record(
                &id("staged"),
                &ChangeOrigin::Filesystem,
                &tadoru_core::Acting::server(),
                "a copy",
                UnixSeconds::new(300),
            )
            .unwrap()
        else {
            panic!("a new identifier");
        };
        let staged = manager
            .generations
            .stage_with_marks(revision, Some(running), &files, Vec::new(), marks)
            .unwrap();
        let bytes = staged.generation().to_bytes().unwrap();
        drop(staged);
        manager.control.stage_again_for_tests(&id("staged"), &bytes);
        let recovered = manager.recover(UnixSeconds::new(310)).unwrap();
        let current = manager.generations.current().unwrap();
        if marked {
            assert_eq!(recovered.finished, [id("staged")]);
            assert_eq!(current, Some(revision));
        } else {
            assert_eq!(recovered.unfinishable.len(), 1);
            assert!(
                recovered.unfinishable[0].1.contains("forward"),
                "{recovered:?}"
            );
            assert_eq!(current, Some(running));
        }
    }
}

/// The recovery refuses a staged set that breaks a rule at its files, where no journal mends
/// it. The staged files give `example.test` an MX at `mail.other.test`, which the files of
/// `other.test` hold as an alias, and no journal changes it. The parent stays current. The
/// control: an MX at the address `ns.other.test` is activated.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_refuses_a_staged_set_that_breaks_a_rule_at_its_files() {
    for (target, refused) in [("mail", true), ("ns", false)] {
        let (dir, manager, _live) = serving();
        add_other(&manager);
        let running = manager.generations.current().unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        let records = format!("{ZONE_RECORDS}mx IN MX 10 {target}.other.test.\n");
        files.insert(
            std::path::PathBuf::from("zones/example-test/records.zone"),
            (records.into_bytes(), crate::generation::Scope::Shared),
        );
        let revision = left_staged(
            &manager,
            running.value(),
            &files,
            marks_of(&manager, running.value()),
        );
        drop(manager);
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(UnixSeconds::new(310)).unwrap();
        let current = manager.generations.current().unwrap();
        if refused {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(reason.contains("is an alias"), "{reason}");
            assert_eq!(current, Some(running));
        } else {
            assert_eq!(recovered.finished, [id("staged")], "{recovered:?}");
            assert_eq!(current, Some(Revision::new(revision)));
        }
    }
}

/// A crash before the flip leaves a generation staged, and then the journal of `example.test`
/// is damaged on the disk. Where the generation changes the records of that zone, the recovery
/// refuses it as the write path does, and the parent stays current. Where it changes only
/// `server.toml`, the recovery activates it, and the next start stops the zone. So it does
/// where it changes only the update policy in `zone.toml`: the test of a change reads the
/// records and the apex alone.
#[cfg(debug_assertions)]
#[test]
fn the_recovery_refuses_a_staged_change_of_a_zone_whose_journal_stops() {
    for (path, content) in [
        (
            "zones/example-test/records.zone",
            format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        ),
        ("server.toml", String::from("# staged\n")),
        ("zones/example-test/zone.toml", policy_meta()),
    ] {
        let edits_records = path.ends_with("records.zone");
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .zones()
                .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
                .unwrap();
        }
        generation(&manager, "note", note(), 250);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        let mut files = manager.current_files(Some(running)).unwrap();
        files.insert(
            std::path::PathBuf::from(path),
            (content.into_bytes(), crate::generation::Scope::Shared),
        );
        // The policy is outside the records, and the apex stays, so only the records edit is a
        // change.
        assert_eq!(
            manager
                .zone_unchanged(Some(&record), &files, &example_test())
                .unwrap(),
            !edits_records,
            "{path}"
        );
        let revision = left_staged(
            &manager,
            running.value(),
            &files,
            marks_of(&manager, running.value()),
        );
        drop(manager);
        let mut journal_bytes = std::fs::read(journal(&dir)).unwrap();
        let at = journal_bytes.len() - 40;
        journal_bytes[at] ^= 0x01;
        std::fs::write(journal(&dir), &journal_bytes).unwrap();
        let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
        let recovered = manager.recover(UnixSeconds::new(310)).unwrap();
        let current = manager.generations.current().unwrap();
        if edits_records {
            assert_eq!(recovered.unfinishable.len(), 1, "{recovered:?}");
            let reason = &recovered.unfinishable[0].1;
            assert!(
                reason.contains("changes, and the next start would stop it"),
                "{reason}"
            );
            assert_eq!(current, Some(running));
            continue;
        }
        assert_eq!(recovered.finished, [id("staged")], "{path}: {recovered:?}");
        assert_eq!(current, Some(Revision::new(revision)));
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1);
        assert_eq!(replayed.stopped[0].0, example_test());
    }
}

/// The replay of the start holds the lock of the applier until the heads are set: an update
/// sent while the replayed snapshot is published waits, and then finds the zone served
/// holding its journal. A second start replays it.
#[test]
fn an_update_waits_for_the_replay_of_the_start() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(190)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let (sent, done) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let manager = &manager;
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                scope.spawn(move || {
                    let outcome = manager
                        .zones()
                        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300));
                    sent.send(outcome).unwrap();
                });
                std::thread::sleep(Duration::from_millis(200));
                assert!(done.try_recv().is_err(), "the update ran inside the replay");
                live.publish(snapshot);
                Ok::<(), crate::command::CommandError>(())
            })
            .unwrap();
    });
    assert!(matches!(done.recv().unwrap(), Ok(UpdateDone::Applied)));
    assert!(serves(&live, "a") && serves(&live, "b"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert!(serves(&live, "a") && serves(&live, "b"));
}

/// Updates build two zones whose replays need each other: each names the mail host of the
/// other once that host is an address. Neither passes alone, so where a third zone breaks a
/// check, the passes stall, and the set with every zone but the third is kept.
#[test]
fn zones_whose_replays_need_each_other_keep_them() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    need_each_other(&manager);
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    let mut kept: Vec<_> = replayed.replayed.iter().map(|(id, _)| id.clone()).collect();
    kept.sort();
    assert_eq!(
        kept,
        [example_test(), other_test()],
        "{:?}",
        replayed.stopped
    );
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
    assert!(serves(&live, "mx"));
    manager
        .zones()
        .submit_update(command("e4", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 27],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o4", more), UnixSeconds::new(301))
        .unwrap();
}

/// An update before the replay of the start sets a head. Where the replay then stops that zone,
/// the head becomes unsettled, so the next update is refused rather than written onto files
/// that do not hold the update before it.
#[test]
fn a_stopped_zone_loses_the_head_of_an_update_before_the_replay() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    with_records(&manager, "mail IN A 192.0.2.25\n");
    manager
        .zones()
        .submit_update(
            command("e1", update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 17];
    alias.extend_from_slice(b"\x02ns\x07example\x04test\x00");
    manager
        .zones()
        .submit_update(
            command("e2", update(&alias, b"\x04mail")),
            UnixSeconds::new(201),
        )
        .unwrap();
    drop(manager);
    // A start whose reconcile published the files, and an update of `other.test` before the
    // replay takes the lock: its MX names `mail.example.test`, an address in the files.
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(190)).unwrap();
    let running = manager.generations.current().unwrap().unwrap();
    live.publish(crate::command::tests::served_of(&manager, running.value()));
    let snapshot = manager.snapshot_of(running).unwrap();
    let mx = update_in(OTHER, &mx_to(b"\x07example\x04test\x00"), b"\x02mx");
    manager
        .zones()
        .submit_update(command_other("o1", mx), UnixSeconds::new(250))
        .unwrap();
    let replayed = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
        })
        .unwrap();
    assert_eq!(replayed.replayed, [(example_test(), 2)]);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0, other_test());
    let next = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    let refused = manager
        .zones()
        .submit_update(command_other("o2", next), UnixSeconds::new(300));
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("is stopped")
        ),
        "{refused:?}"
    );
    assert!(matches!(
        manager.head(&other_test()),
        Some(Head::Unsettled { .. })
    ));
}

/// A head that is unsettled before the replay stays unsettled: the disk can lack the frame
/// that the replay read, so the zone takes no further update in this process.
#[test]
fn an_unsettled_head_stays_unsettled_through_the_replay() {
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
    let known = JournalPlace {
        journal: reading.header.id.octets(),
        sequence: 0,
    };
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        manager.set_head(&example_test(), Head::Unsettled { known });
    });
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"));
    let refused = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300));
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
        ),
        "{refused:?}"
    );
}

/// An update before the replay onto a journal that held no transaction sets a head. Where the
/// replay then leaves the zone at its files, the head becomes unsettled, so the next update is
/// refused rather than written onto files that lack the update before it.
#[cfg(debug_assertions)]
#[test]
fn a_zone_at_its_files_loses_the_head_of_an_update_before_the_replay() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o1", more), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "note", note(), 250);
        hand_made_journal(&dir);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(260))
            .unwrap();
    });
    assert_eq!(replayed.replayed, [(other_test(), 1)]);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.stopped);
    assert!(replayed.at_files[0].1.contains("made while"));
    let refused = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300));
    assert!(
        matches!(
            &refused,
            Err(UpdateFailed::Failed { reason }) if reason.contains("did not settle")
        ),
        "{refused:?}"
    );
}

/// An update whose publish panicked is left at `received` with its transaction on disk. The
/// start recovers it and then replays it, so the change is served and the zone takes the next
/// update.
#[test]
fn the_start_recovers_and_then_replays_an_update() {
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
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Activated
    );
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert!(serves(&live, "a"));
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .unwrap();
}

/// A whole transaction that does not replay stops the zone, and leaves the journal, its torn
/// tail included, as it was.
#[cfg(debug_assertions)]
#[test]
fn a_transaction_that_does_not_replay_leaves_the_journal_as_it_was() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut open, reading) = Journal::open_reading(&zones_dir, &example_test()).unwrap();
    let first = &reading.transactions[0].0;
    let mut wrong = first.clone();
    wrong.sequence = 2;
    wrong.serial_before = first.serial_before.plus(7);
    wrong.serial_after = first.serial_after.plus(7);
    open.append(&wrong).unwrap();
    drop(open);
    let path = journal(&dir);
    let mut torn = std::fs::read(&path).unwrap();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty() && replayed.cut.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("serial"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
    assert_eq!(std::fs::read(&path).unwrap(), torn, "the journal as it was");
}

/// A `[[forward]]` added after an update removed its cut is refused, because the check of the
/// generation replays the journal. The next change of `server.toml` still passes. A generation
/// that a build before the replay checked against its files alone leaves such a forward. The
/// start then stops the zone whose replay breaks the check across the files. An unrelated
/// change is then refused too, because the next start reads the stopped zone. Neither journal
/// command takes that zone, because its journal replays. A change that deletes the forward
/// passes, and the zone stays stopped. A records edit of that zone, after which its journal
/// does not replay, is refused.
#[test]
fn a_replay_that_breaks_a_check_across_files_stops_the_zone() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(200))
        .unwrap();
    let forward = || {
        crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        )
    };
    let error = manager
        .submit(
            crate::command::tests::command("forward", forward()),
            UnixSeconds::new(260),
        )
        .expect_err("the replayed zone answers the name of the forward");
    assert!(error.to_string().contains("forward"), "{error}");
    let toml = crate::command::tests::replace("server.toml", "# a change\n");
    generation(&manager, "server", toml, 270);
    generation_of_files(&manager, "forward-again", forward(), 280);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.replayed.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("across the files"),
        "{}",
        replayed.stopped[0].1
    );
    // An unrelated change is refused too. The zone held stopped is in the set, as the next
    // start reads it, and its replay breaks the check across the files.
    let error = manager
        .submit(
            crate::command::tests::command("unrelated", note_at("unrelated")),
            UnixSeconds::new(290),
        )
        .expect_err("the next start would refuse the set");
    assert!(error.to_string().contains("forward"), "{error}");
    // The journal replays, so neither journal command takes the zone.
    for refusal in [
        stopped(&dir)
            .stopped()
            .decide_cut(&example_test(), None)
            .map(drop),
        stopped(&dir)
            .stopped()
            .decide_remake(&example_test())
            .map(drop),
    ] {
        let error = refusal.expect_err("the start does not stop the zone for its journal");
        assert!(error.to_string().contains("does not stop it"), "{error}");
    }
    // A change that deletes the forward passes, and the zone stays stopped.
    let toml = crate::command::tests::replace("server.toml", "# no forward\n");
    generation(&manager, "no-forward", toml, 295);
    assert!(stop_of(&live).flatten().is_some());
    // A records edit of the stopped zone after which its journal does not replay is refused.
    let at_two = delegated.replace("( 1 3600", "( 2 3600");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &at_two);
    let error = manager
        .submit(
            crate::command::tests::command("edit", edit),
            UnixSeconds::new(300),
        )
        .expect_err("the journal does not replay onto the edit");
    assert!(error.to_string().contains("would stop it"), "{error}");
}

/// A zone whose journal cannot be replayed is stopped, with the reason: a journal short of a
/// transaction that the ledger knows, and a journal damaged in a whole frame.
#[test]
fn a_journal_that_cannot_be_replayed_stops_the_zone() {
    type Damage = fn(&[u8]) -> Vec<u8>;
    let cases: [(&str, Damage); 2] = [
        ("short of the ledger", |whole| {
            whole[..whole.len() - 5].to_vec()
        }),
        ("damaged", |whole| {
            let mut damaged = whole.to_vec();
            let at = whole.len() - 40;
            damaged[at] ^= 0x01;
            damaged
        }),
    ];
    for (what, damage) in cases {
        let (dir, manager, _live) = serving();
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .zones()
                .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
                .unwrap();
        }
        drop(manager);
        let path = journal(&dir);
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, damage(&whole)).unwrap();
        let (_manager, live, replayed) = restarted(&dir);
        assert!(replayed.replayed.is_empty(), "{what}");
        assert_eq!(replayed.stopped.len(), 1, "{what}");
        assert_eq!(replayed.stopped[0].0, example_test(), "{what}");
        let reason = &replayed.stopped[0].1;
        // A journal that ends short of a known pair is lost by the rule of a lost journal.
        let named = if what == "damaged" {
            "damaged"
        } else {
            "does not reach sequence"
        };
        assert!(reason.contains(named), "{what}: {reason}");
        assert!(
            !serves(&live, "a") && !serves(&live, "b"),
            "{what}: the published zone holds neither record"
        );
    }
}

/// A journal that does not hold the marks of the revision stops its zone. Where the revision
/// lists the zone as unmarked, the zone serves its files, and so it does once the
/// journal is missing. A listed journal that is damaged, or whose header is cut short, stops
/// the zone and stays as it is.
#[cfg(debug_assertions)]
#[test]
fn a_journal_against_its_marks_or_listed_is_not_replayed() {
    // Marked at the next generation, then replaced by another journal of the same zone.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    std::fs::remove_file(&path).unwrap();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("not the current journal"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));

    // Listed as unmarked: a journal the ledger knows no first revision of.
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
    generation(&manager, "note", note(), 250);
    drop(manager);
    let listed = std::fs::read(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(
        replayed.at_files[0].1.contains("unmarked"),
        "{}",
        replayed.at_files[0].1
    );
    assert!(!serves(&live, "a"));
    assert_eq!(stop_of(&live), Some(None));
    drop(manager);

    // Listed and damaged: the damage stops the zone.
    let mut damaged = listed.clone();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x01;
    std::fs::write(journal(&dir), &damaged).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("damaged"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);
    drop(manager);

    // Listed, with a header cut short: the journal stays, and the zone is stopped.
    std::fs::write(journal(&dir), b"TADORUJ1").unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.cut.is_empty());
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TADORUJ1");
    drop(manager);

    // Listed as unmarked, and then missing: the zone serves its files.
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(
        replayed.at_files[0].1.contains("missing"),
        "{}",
        replayed.at_files[0].1
    );
    assert_eq!(stop_of(&live), Some(None));
}

/// Take away the zones of `command`, as a command recorded before migration 5 has none.
#[cfg(debug_assertions)]
fn forget_zones(manager: &ConfigManager, command: &str) {
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "DELETE FROM command_zones WHERE command = '{command}'"
        ))
        .unwrap();
}

/// An update whose transaction the last run appended and whose outcome it never wrote is
/// finished `activated` with its place by the recovery, not discarded.
#[cfg(debug_assertions)]
#[test]
fn a_command_in_the_journal_is_finished_by_the_recovery() {
    let (dir, manager) = crate::command::tests::manager();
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
    let place = journal_naming(&dir, "u1");
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert!(recovered.discarded.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [place]);
    assert_eq!(
        manager.control.highest_sequence(place.journal).unwrap(),
        Some(1)
    );
}

/// An update not in any journal is discarded, with a reason that names the journal. A change
/// of the configuration left at `received` keeps the reason of staging.
#[cfg(debug_assertions)]
#[test]
fn a_command_not_in_the_journal_is_discarded() {
    let (dir, manager) = crate::command::tests::manager();
    journal_naming(&dir, "someone-else");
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
    manager
        .control
        .record(
            &id("c1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(110),
        )
        .unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert!(recovered.journaled.is_empty());
    assert_eq!(recovered.discarded.len(), 2);
    let update = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(update.state, CommandState::Failed);
    assert!(update.problem.unwrap().contains("journal"));
    let change = manager.control.get(&id("c1")).unwrap().unwrap();
    assert!(change.problem.unwrap().contains("staged"));
}

/// A place that another command holds cannot be given to a second one: the command is written
/// off with the reason, and the recovery goes on.
#[cfg(debug_assertions)]
#[test]
fn a_place_held_by_another_command_is_written_off() {
    let (dir, manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(90),
        )
        .unwrap();
    manager
        .control
        .finish_in_journals(
            &id("u0"),
            CommandState::Activated,
            None,
            UnixSeconds::new(95),
            &[place],
        )
        .unwrap();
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
    assert_eq!(recovered.unfinishable.len(), 1);
    assert!(
        recovered.unfinishable[0].1.contains("u0"),
        "{:?}",
        recovered
    );
    assert!(recovered.journaled.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());
    assert_eq!(manager.control.places_of(&id("u0")).unwrap(), [place]);
}

/// The scan counts the whole frames before a short last frame, reads only the commands it is
/// asked for, skips a file beside the zones, follows a link to a zone, and reports a journal
/// damaged after its header, one whose header does not read, one whose header names another
/// zone, and one it cannot read at all.
#[cfg(debug_assertions)]
#[test]
fn the_scan_reads_whole_frames_and_reports_what_it_cannot_read() {
    let (dir, _manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let whole = std::fs::read(journal(&dir)).unwrap();
    let mut second = Vec::new();
    Transaction {
        kind: Kind::Change,
        sequence: 2,
        serial_before: Serial::new(2),
        serial_after: Serial::new(3),
        time: 1,
        command: command_digest(&id("u2")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    }
    .write(&mut second)
    .unwrap();

    // A frame of `u2` cut by one octet is a short last frame: `u1` before it counts.
    let mut short = whole.clone();
    short.extend_from_slice(&second[..second.len() - 1]);
    std::fs::write(journal(&dir), &short).unwrap();
    assert!(matches!(
        zone::journal::read(&short).unwrap().end,
        zone::journal::End::Short { .. }
    ));
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1", "u2"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert_eq!(scan.places_in(&command_digest(&id("u1")), &[]), [place]);
    assert!(scan.places_in(&command_digest(&id("u2")), &[]).is_empty());
    assert!(scan.complete_for(&[]));
    assert!(
        journaled_commands(
            &zones,
            &wanted(&["u9"]),
            &|_, _, _| None,
            &Default::default()
        )
        .places
        .is_empty()
    );

    // Damage with a whole frame after it can hide a command, so the journal is unread.
    let mut damaged = whole.clone();
    damaged.extend_from_slice(&[0xff; 40]);
    damaged.extend_from_slice(&second);
    std::fs::write(journal(&dir), &damaged).unwrap();
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1", "u2"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert!(scan.places.is_empty());
    assert!(!scan.complete_for(&[]));
    std::fs::write(journal(&dir), &whole).unwrap();

    std::fs::write(zones.join(".DS_Store"), b"a file beside the zones").unwrap();
    std::fs::create_dir_all(zones.join("broken")).unwrap();
    std::fs::write(zones.join("broken").join(FILE), b"not a journal").unwrap();
    std::fs::create_dir_all(zones.join("moved")).unwrap();
    std::fs::copy(journal(&dir), zones.join("moved").join(FILE)).unwrap();
    std::fs::create_dir_all(zones.join("folder").join(FILE)).unwrap();
    let scan = journaled_commands(
        &zones,
        &wanted(&["u1"]),
        &|_, _, _| None,
        &Default::default(),
    );
    assert_eq!(
        scan.unread.iter().map(String::as_str).collect::<Vec<_>>(),
        ["broken", "folder", "moved"]
    );
    assert!(!scan.unlisted);
    assert!(!scan.complete_for(&[]));
}

/// A command whose journal could not be read stays at `received`, and the next start that
/// reads it finishes it. A zones directory that cannot be listed keeps every such command.
#[cfg(debug_assertions)]
#[test]
fn a_command_whose_journal_cannot_be_read_waits() {
    let (dir, manager) = crate::command::tests::manager();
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
    journal_naming(&dir, "u1");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::create_dir_all(journal(&dir)).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u1")]);
    assert!(!recovered.is_empty());
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);

    std::fs::remove_dir(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);

    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(100),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let _ = std::fs::remove_dir_all(&zones);
    std::fs::write(&zones, b"not a directory").unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// A zone directory that is a link is not followed, as the writer of the journal follows none:
/// the scan leaves the zone unread, and finds no place of the command through the link. The
/// control: the directory itself back in its place, the scan finds the place.
/// Break run: the scan reads each journal by its path, and the place is found through the link.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn the_scan_leaves_a_linked_zone_directory_unread() {
    let (dir, _manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let elsewhere = dir.path().join("elsewhere");
    let scan = || {
        journaled_commands(
            &zones,
            &wanted(&["u1"]),
            &|_, _, _| None,
            &Default::default(),
        )
    };
    std::fs::rename(zones.join("example-test"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, zones.join("example-test")).unwrap();
    let linked = scan();
    assert!(
        linked.places_in(&command_digest(&id("u1")), &[]).is_empty(),
        "no place through the link"
    );
    assert_eq!(
        linked.unread.iter().collect::<Vec<_>>(),
        ["example-test"],
        "the linked zone is unread"
    );
    assert!(!linked.complete_for(&["example-test".to_owned()]));

    std::fs::remove_file(zones.join("example-test")).unwrap();
    std::fs::rename(&elsewhere, zones.join("example-test")).unwrap();
    let control = scan();
    assert_eq!(control.places_in(&command_digest(&id("u1")), &[]), [place]);
    assert!(control.complete_for(&[]));
}

/// A command that names no zone, as one from before migration 5, waits for every zone. Found
/// in one journal while another journal is unread, it waits: its other places can be in the
/// journal not read. The next start that reads both finishes it with both, and the highest
/// sequence of each journal moves. A change of the configuration left at `received` waits for
/// no zone, and is discarded whatever the journals say.
#[cfg(debug_assertions)]
#[test]
fn a_command_that_names_no_zone_waits_for_every_zone() {
    let (dir, manager) = crate::command::tests::manager();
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
    forget_zones(&manager, "u1");
    manager
        .control
        .record(
            &id("c1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(110),
        )
        .unwrap();
    let first = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    drop(other);
    let second_path = zones.join("other-zone").join(FILE);
    let bytes = std::fs::read(&second_path).unwrap();
    std::fs::remove_file(&second_path).unwrap();
    std::fs::create_dir_all(&second_path).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(recovered.discarded, [id("c1")]);
    assert!(manager.control.places_of(&id("u1")).unwrap().is_empty());

    std::fs::remove_dir(&second_path).unwrap();
    std::fs::write(&second_path, &bytes).unwrap();
    let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    let mut places = manager.control.places_of(&id("u1")).unwrap();
    places.sort_by_key(|place| (place.journal, place.sequence));
    let second = JournalPlace {
        journal: header.id.octets(),
        sequence: 1,
    };
    let mut expected = vec![first, second];
    expected.sort_by_key(|place| (place.journal, place.sequence));
    assert_eq!(places, expected);
    assert_eq!(
        manager.control.highest_sequence(second.journal).unwrap(),
        Some(1)
    );
}

/// A journal that ends short of what the ledger knows is not a torn append: it lost a
/// transaction. The zone has no anchor, because the ledger records no row of the journal, so
/// the scan of the zone is not complete and the command waits.
#[cfg(debug_assertions)]
#[test]
fn a_journal_behind_the_ledger_makes_the_command_wait() {
    let (dir, manager) = crate::command::tests::manager();
    let place = journal_naming(&dir, "u1");
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(90),
        )
        .unwrap();
    manager
        .control
        .finish_in_journals(
            &id("u0"),
            CommandState::Activated,
            None,
            UnixSeconds::new(95),
            &[JournalPlace {
                journal: place.journal,
                sequence: 2,
            }],
        )
        .unwrap();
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
    assert_eq!(recovered.waiting, [id("u1")]);
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A link to nothing, in place of the zones, of a zone or of a journal, makes the command
/// wait: the target can come back. A journal whose sequence is past what the ledger holds
/// makes it wait too.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn a_link_to_nothing_and_a_sequence_too_high_make_the_command_wait() {
    let nowhere = |dir: &tempfile::TempDir| dir.path().join("nowhere");
    let zones_of = |dir: &tempfile::TempDir| dir.path().join("state").join(crate::ZONES_DIR);
    // What a case makes under the state root: the zones, then where a link points.
    type Make = fn(&tempfile::TempDir, std::path::PathBuf, std::path::PathBuf);
    let cases: [(&str, Make); 4] = [
        ("zones", |_, zones, nowhere| {
            std::fs::remove_dir_all(&zones).unwrap();
            std::os::unix::fs::symlink(nowhere, zones).unwrap();
        }),
        ("zone", |_, zones, nowhere| {
            std::os::unix::fs::symlink(nowhere, zones.join("example-test")).unwrap();
        }),
        ("journal", |_, zones, nowhere| {
            std::fs::create_dir_all(zones.join("example-test")).unwrap();
            std::os::unix::fs::symlink(nowhere, zones.join("example-test").join(FILE)).unwrap();
        }),
        ("sequence", |_, zones, _| {
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: u64::MAX,
                base_checksum: [0; 32],
                replacement: None,
            };
            Journal::create(&zones, &header).unwrap();
        }),
    ];
    for (name, make) in cases {
        let (dir, manager) = crate::command::tests::manager();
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
        std::fs::create_dir_all(zones_of(&dir)).unwrap();
        make(&dir, zones_of(&dir), nowhere(&dir));
        let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
        assert_eq!(recovered.waiting, [id("u1")], "{name}");
    }
}

/// A command waits for the zones it names alone. A journal of another zone that does not read
/// leaves it decided, and a copy of its transaction in the journal of another zone gives it no
/// place there, because an update writes the journal of its own zone alone.
#[cfg(debug_assertions)]
#[test]
fn a_command_of_another_zone_is_decided() {
    let (dir, manager) = crate::command::tests::manager();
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
    let first = journal_naming(&dir, "u1");
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 1,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    drop(other);
    std::fs::create_dir_all(zones.join("gone-zone").join(FILE)).unwrap();
    // A link to nothing in place of a zone keeps only that zone undecided.
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("nowhere"), zones.join("dangling-zone")).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert!(recovered.waiting.is_empty(), "{:?}", recovered.waiting);
    assert_eq!(manager.control.places_of(&id("u1")).unwrap(), [first]);
    assert_eq!(
        manager
            .control
            .highest_sequence(header.id.octets())
            .unwrap(),
        None
    );
}

/// A waiting update of a zone whose current journal is lost waits, and the command of another
/// zone is decided. The journal is in place and missing, as a file or with its directory, and a
/// waiting command names the zone, or names no zone, which reads every zone of the ledger. A
/// file of another journal of the zone is lost too. A name that is not a directory in place of
/// the zone does not read. Where the journal was never in place and its file is missing, it
/// took no append and is not lost, so the update is decided too.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_update_of_a_lost_zone_waits() {
    // What stands in place of the journal of the zone.
    #[derive(Debug, Clone, Copy)]
    enum Loss {
        File,
        Directory,
        OtherJournal,
        NotADirectory,
    }
    let cases = [
        ("in place, file missing", true, Loss::File, false, true),
        (
            "never in place, file missing",
            false,
            Loss::File,
            false,
            false,
        ),
        ("directory missing", true, Loss::Directory, false, true),
        (
            "directory missing, no zone named",
            true,
            Loss::Directory,
            true,
            true,
        ),
        ("another journal", true, Loss::OtherJournal, false, true),
        ("not a directory", false, Loss::NotADirectory, false, true),
    ];
    for (case, in_place, loss, no_zone, waits) in cases {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        // The zone is neither marked nor listed, so the journal made under the running
        // revision is its anchor, and the lost rule reads it.
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert!(
            record.journals.is_empty() && record.unmarked.is_empty(),
            "{case}"
        );
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        drop(Journal::create(&zones, &header).unwrap());
        if in_place {
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        match loss {
            Loss::File => std::fs::remove_file(journal(&dir)).unwrap(),
            Loss::Directory => std::fs::remove_dir_all(zones.join("example-test")).unwrap(),
            Loss::OtherJournal => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let other = Header {
                    id: new_id(),
                    ..header.clone()
                };
                drop(Journal::create(&zones, &other).unwrap());
            }
            Loss::NotADirectory => {
                std::fs::remove_dir_all(zones.join("example-test")).unwrap();
                std::fs::write(zones.join("example-test"), b"a file").unwrap();
            }
        }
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
        if no_zone {
            forget_zones(&manager, "u1");
        }
        manager
            .control
            .record_without_revision(
                &id("u2"),
                &origin(),
                &tadoru_core::Acting::server(),
                "update",
                &["other-zone"],
                UnixSeconds::new(101),
            )
            .unwrap();
        let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
        if waits {
            assert_eq!(recovered.waiting, [id("u1")], "{case}");
            assert_eq!(recovered.discarded, [id("u2")], "{case}");
        } else {
            assert!(
                recovered.waiting.is_empty(),
                "{case}: {:?}",
                recovered.waiting
            );
            assert_eq!(recovered.discarded, [id("u1"), id("u2")], "{case}");
        }
    }
}

/// A ledger that cannot answer a read of the judge leaves the update waiting, rather than a
/// scan read as complete: the zones of its journals where the command names no zone, the links
/// that the chain reads, with a file or a missing one, and the highest sequence of the journal
/// in the file.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_cannot_answer_the_judge_keeps_the_update_waiting() {
    for (case, table) in [
        ("the zones of the journals", "journals"),
        ("the links", "journal_links"),
        ("the links, no file", "journal_links"),
        ("the highest sequences", "journal_highest"),
    ] {
        // A running revision, so that the judge builds the chain of the zone.
        let (dir, manager, _live) = serving();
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
        match case {
            // No zone is on the disk, so only the ledger can name one.
            "the zones of the journals" => forget_zones(&manager, "u1"),
            // The zone that the command names has no directory, so its file is missing.
            "the links, no file" => {}
            _ => drop(journal_naming(&dir, "u9")),
        }
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
            .unwrap();
        let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
        assert_eq!(recovered.waiting, [id("u1")], "{case}");
    }
}

/// A command that names no zone and wrote to two journals is finished with both places, and
/// the highest sequence of each moves.
#[cfg(debug_assertions)]
#[test]
fn a_command_in_two_journals_gets_both_places() {
    let (dir, manager) = crate::command::tests::manager();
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
    forget_zones(&manager, "u1");
    let first = journal_naming(&dir, "u1");
    let header = Header {
        zone: zone::ZoneId::new("other-zone").unwrap(),
        id: new_id(),
        base: 4,
        base_checksum: [0; 32],
        replacement: None,
    };
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let mut other = Journal::create(&zones, &header).unwrap();
    other
        .append(&Transaction {
            kind: Kind::Change,
            sequence: 5,
            serial_before: Serial::new(1),
            serial_after: Serial::new(2),
            time: 1,
            command: command_digest(&id("u1")),
            removed: Vec::new(),
            added: Vec::new(),
            noted: Vec::new(),
        })
        .unwrap();
    let second = JournalPlace {
        journal: header.id.octets(),
        sequence: 5,
    };
    manager.recover(UnixSeconds::new(200)).unwrap();
    let mut places = manager.control.places_of(&id("u1")).unwrap();
    places.sort_by_key(|place| (place.journal, place.sequence));
    let mut expected = vec![first, second];
    expected.sort_by_key(|place| (place.journal, place.sequence));
    assert_eq!(places, expected);
    assert_eq!(
        manager.control.highest_sequence(second.journal).unwrap(),
        Some(5)
    );
}

/// One recovery that meets a change of the configuration at `received`, an update in a
/// journal and an update in none decides each in its own way.
#[cfg(debug_assertions)]
#[test]
fn a_mixed_recovery_decides_each_command() {
    let (dir, manager) = crate::command::tests::manager();
    manager
        .control
        .record(
            &id("c1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(90),
        )
        .unwrap();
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
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(110),
        )
        .unwrap();
    journal_naming(&dir, "u1");
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    assert_eq!(recovered.discarded, [id("c1"), id("u2")]);
    assert!(recovered.waiting.is_empty());
}

/// The real path: the append is on disk, the publish panics before the outcome, and the next
/// start finishes the command from its journal.
#[test]
fn an_update_whose_publish_panicked_is_finished_at_the_next_start() {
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
    assert_eq!(
        manager.control.get(&id("u1")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let restarted = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let recovered = restarted.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u1")]);
    let places = restarted.control.places_of(&id("u1")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].sequence, 1);
    // A retry of the command gets the answer of a change that was made.
    assert_eq!(
        restarted
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(400))
            .unwrap(),
        UpdateDone::Repeated
    );
}

/// The marks of the running generation alone tell that a journal lost a transaction: a journal
/// cut to its header, missing, or cut below its header, while the marks name its transaction 1
/// and the ledger holds no place and no highest sequence of it. The command waits, and the
/// start after the journal comes back finishes it. A record of the generation that cannot be
/// read waits too.
#[cfg(debug_assertions)]
#[test]
fn the_marks_alone_keep_a_command_waiting() {
    type Damage = fn(&std::path::Path, &[u8], usize);
    let cases: [(&str, Damage); 5] = [
        ("cut to its header", |path, _, header| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..header]).unwrap();
        }),
        ("missing", |path, _, _| std::fs::remove_file(path).unwrap()),
        ("cut below its header", |path, _, _| {
            let bytes = std::fs::read(path).unwrap();
            std::fs::write(path, &bytes[..10]).unwrap();
        }),
        ("its zone directory gone", |path, _, _| {
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }),
        ("the zones directory gone", |path, _, _| {
            std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap()).unwrap();
        }),
    ];
    for (name, damage) in cases {
        let (dir, manager, _live) = serving();
        let place = journal_naming(&dir, "u2");
        let served = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(place.journal, "example-test", 0, [0; 32], served)
            .unwrap();
        manager.control.record_in_place(place.journal).unwrap();
        manager
            .control
            .record_without_revision(
                &id("u2"),
                &origin(),
                &tadoru_core::Acting::server(),
                "update",
                &["example-test"],
                UnixSeconds::new(150),
            )
            .unwrap();
        generation(&manager, "note", note(), 160);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(record.journals[0].head.sequence, 1, "{name}: marked at 1");
        let whole = std::fs::read(journal(&dir)).unwrap();
        let (_, header) = Header::read(&whole).unwrap();
        damage(&journal(&dir), &whole, header);
        let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
        assert_eq!(recovered.waiting, [id("u2")], "{name}");
        std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
        std::fs::write(journal(&dir), &whole).unwrap();
        let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
        assert_eq!(
            recovered.journaled,
            [id("u2")],
            "{name}: the journal came back"
        );
    }

    // A pointer to a revision that has no record leaves the marks unknown: the update waits,
    // and `recover` returns. The check of the running generation then stops the start in the
    // binary. A pointer that does not read stops `recover`, and the update is not decided
    // before that.
    for (pointer, starts) in [("99\n", true), ("not a number\n", false)] {
        let (dir, manager, _live) = serving();
        journal_naming(&dir, "u2");
        manager
            .control
            .record_without_revision(
                &id("u2"),
                &origin(),
                &tadoru_core::Acting::server(),
                "update",
                &["example-test"],
                UnixSeconds::new(150),
            )
            .unwrap();
        std::fs::write(
            dir.path().join("state").join("generations").join("current"),
            pointer,
        )
        .unwrap();
        let recovered = manager.recover(UnixSeconds::new(200));
        assert_eq!(recovered.is_ok(), starts, "{pointer}");
        if let Ok(recovered) = recovered {
            assert_eq!(recovered.waiting, [id("u2")], "{pointer}");
        }
        assert_eq!(
            manager.control.get(&id("u2")).unwrap().unwrap().state,
            CommandState::Received,
            "{pointer}"
        );
    }
}

/// A zone that the running generation lists as unmarked has a journal with history, so its
/// journal missing is a lost journal, and the command waits.
#[test]
fn a_missing_journal_of_a_listed_zone_keeps_the_command_waiting() {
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
        260,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(record.journals.is_empty());
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(300),
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// The scan reads the marks after the staged commands are settled: a generation left staged
/// that marks the journal is activated first, and its marks keep the update waiting where
/// the journal lost the transaction they name. The start after the journal comes back
/// finishes it.
#[cfg(debug_assertions)]
#[test]
fn the_scan_reads_the_marks_of_the_generation_the_recovery_activates() {
    use crate::generation::{JournalMark, Marks, ZoneMarks};
    let (dir, manager, _live) = serving();
    let place = journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    let whole = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&whole).unwrap();
    let mark = |sequence: u64, checksum: [u8; 32]| JournalMark {
        journal: place.journal,
        sequence,
        checksum,
    };
    let mut files = manager.current_files(Some(Revision::new(1))).unwrap();
    files.insert(
        std::path::PathBuf::from("notes/a.md"),
        (b"x\n".to_vec(), crate::generation::Scope::Shared),
    );
    let marks = Marks {
        zones: vec![ZoneMarks {
            zone: "example-test".into(),
            base: mark(0, [0; 32]),
            head: mark(1, reading.transactions[0].1),
        }],
        unmarked: Vec::new(),
        thaws: Vec::new(),
        moves: Vec::new(),
        catalogs: Default::default(),
    };
    let staged = manager
        .generations
        .stage_with_marks(
            Revision::new(2),
            Some(Revision::new(1)),
            &files,
            Vec::new(),
            marks,
        )
        .unwrap();
    let generation = staged.generation().clone();
    drop(staged);
    manager
        .control
        .record(
            &id("c2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "a change",
            UnixSeconds::new(160),
        )
        .unwrap();
    manager
        .control
        .stage_again_for_tests(&id("c2"), &generation.to_bytes().unwrap());
    let (_, header) = Header::read(&whole).unwrap();
    std::fs::write(journal(&dir), &whole[..header]).unwrap();

    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.finished, [id("c2")]);
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::write(journal(&dir), &whole).unwrap();
    let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
    assert_eq!(manager.control.places_of(&id("u2")).unwrap(), [place]);
}

/// A pointer that is gone while the store holds a revision is not a first boot: the marks are
/// not known, so the update waits.
#[cfg(debug_assertions)]
#[test]
fn a_lost_pointer_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    std::fs::remove_file(dir.path().join("state").join("generations").join("current")).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
}

/// A store of the generations that is a link to nothing is not a first boot either: the
/// update waits, and it finishes once the store is back.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn a_store_that_is_a_link_to_nothing_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    let store = dir.path().join("state").join("generations");
    let moved = dir.path().join("state").join("generations.moved");
    std::fs::rename(&store, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::remove_file(&store).unwrap();
    std::fs::rename(&moved, &store).unwrap();
    let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
}

/// A state root moved away after the open, with a link to nothing in its place, is not a
/// first boot either: the update waits, and it finishes once the state root is back.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn a_state_root_that_is_gone_keeps_the_update_waiting() {
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    let state = dir.path().join("state");
    let moved = dir.path().join("state.moved");
    std::fs::rename(&state, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &state).unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.waiting, [id("u2")]);
    std::fs::remove_file(&state).unwrap();
    std::fs::rename(&moved, &state).unwrap();
    let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
    assert_eq!(recovered.journaled, [id("u2")]);
}

/// A file raised above the floor of its chain, with a command at `received` whose transaction
/// it holds: the start stops the zone, so the recovery leaves the command waiting. Review found
/// the recovery reading a raised file by its end alone, and finishing the command.
#[test]
fn a_raised_file_that_lacks_its_floor_leaves_the_command_waiting() {
    let (dir, _journal) = checkpointed_at_three();
    pruned_by_hand(&dir, 4);
    let manager = waiting_at_five(&dir);
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u5")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("the journal does not hold"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A file raised to the floor that holds the floor, but a frame of another checksum at the
/// head mark of the running revision: the start stops the zone for its marks, so the recovery
/// leaves the command waiting. The rule of the marks alone refuses it.
#[test]
fn a_raised_file_with_another_head_leaves_the_command_waiting() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), UnixSeconds::new(310))
        .unwrap();
    // A revision that marks the head at 4.
    generation(&manager, "note", note(), 320);
    drop(manager);
    pruned_by_hand(&dir, 3);
    // Frame 4 again, at another time, so its checksum is not that of the head mark.
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let mut changed = Vec::new();
    reading.header.write(&mut changed);
    for (transaction, _) in &reading.transactions {
        let mut transaction = transaction.clone();
        if transaction.sequence == 4 {
            transaction.time += 1;
        }
        transaction.write(&mut changed).unwrap();
    }
    std::fs::write(journal(&dir), changed).unwrap();
    let manager = waiting_at_five(&dir);
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert!(recovered.journaled.is_empty(), "{recovered:?}");
    assert_eq!(
        manager.control.get(&id("u5")).unwrap().unwrap().state,
        CommandState::Received
    );
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("the marks of the revision"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A start whose publish fails records no base: the start runs no zone. The next start takes
/// it. Review found the base taken before the checks of the set and across the files, and
/// before the publish.
#[test]
fn a_start_that_does_not_publish_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    let running = manager.generations.current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let failed = manager.zones().replay_and_publish(snapshot, |_| {
        // Any error, for a publish that fails.
        Err(crate::command::CommandError::Moved {
            base: Revision::new(0),
        })
    });
    assert!(failed.is_err());
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 3);
}

/// A file that a prune raised to the floor, whose replay then breaks a check across the files:
/// the start stops the zone after its replay, and the ledger keeps its base. Review found a
/// test that built the stops by hand, past the replay and the publish.
#[test]
fn a_raised_file_whose_replay_breaks_a_check_across_files_keeps_the_base() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    manager
        .zones()
        .submit_update(command("u0", add("a", 1)), UnixSeconds::new(190))
        .unwrap();
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(195),
    ));
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(200))
        .unwrap();
    let journal_id = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    let forward = crate::command::tests::replace(
        "server.toml",
        "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
    );
    generation_of_files(&manager, "forward", forward, 280);
    drop(manager);
    pruned_by_hand(&dir, 1);
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(
        replayed.stopped[0].1.contains("across the files"),
        "{}",
        replayed.stopped[0].1
    );
    assert_eq!(
        manager.control.journal(journal_id).unwrap().unwrap().base,
        0
    );
}

/// A zone that the checks of the set or across the files stop, after its journal replayed,
/// keeps the base of the ledger, and a zone that runs takes the base of its file.
#[test]
fn a_zone_stopped_after_its_replay_keeps_the_base_of_the_ledger() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    let header = zone::journal::read(&bytes).unwrap().header;
    let mut replayed = Replayed {
        raised: vec![(example_test(), header)],
        stopped: vec![(example_test(), String::from("a check across the files"))],
        ..Replayed::default()
    };
    manager.record_raised(&replayed);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    replayed.stopped.clear();
    manager.record_raised(&replayed);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 3);
}
