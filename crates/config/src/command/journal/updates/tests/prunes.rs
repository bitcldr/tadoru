//! The prune of a journal through the applier: its copy, its locks and its failures.

use super::*;

/// Where every zone owes the result of a change of records, the prune reads nothing, not even
/// the list of the zones: a list that does not read changes nothing.
#[test]
fn a_prune_where_every_zone_owes_reads_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live, _) = due_for_a_prune();
    manager
        .owed
        .lock()
        .unwrap()
        .insert(None, crate::command::Owed::Undecided { command: id("u9") });
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let mode = |mode| {
        std::fs::set_permissions(&zones, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o000);
    let ran = prune_now(&manager);
    mode(0o755);
    assert_eq!(ran, None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A crash between the rename of a prune and the record of its base leaves a file whose base is
/// above the ledger. The start serves the zone, with the update past the base, and the ledger
/// takes the base of the file.
#[test]
fn a_start_takes_the_base_of_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    assert_eq!(
        stopped(&dir)
            .control
            .journal(journal)
            .unwrap()
            .unwrap()
            .base,
        0
    );
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "d"));
    let row = manager.control.journal(journal).unwrap().unwrap();
    assert_eq!(row.base, 3);
    manager
        .zones()
        .submit_update(command("u5", add("e", 5)), UnixSeconds::new(400))
        .unwrap();
    assert!(serves(&live, "e"));
}

/// The same crash, with a command at `received` whose transaction the file holds past the
/// base: the recovery finds it there and finishes it, though the ledger is below the file.
#[test]
fn the_recovery_reads_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(
            &id("u5"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(400),
        )
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut file, _) = Journal::open(&zones, &example_test()).unwrap();
    file.append(&Transaction {
        kind: Kind::Change,
        sequence: 5,
        serial_before: Serial::new(5),
        serial_after: Serial::new(6),
        time: 400,
        command: command_digest(&id("u5")),
        removed: Vec::new(),
        added: Vec::new(),
        noted: Vec::new(),
    })
    .unwrap();
    let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
    assert_eq!(recovered.journaled, [id("u5")]);
    assert_eq!(
        manager.control.places_of(&id("u5")).unwrap(),
        [JournalPlace {
            journal,
            sequence: 5
        }]
    );
}

/// The prune drops the frames behind every kept revision. The ledger takes the new base, and
/// the head moves to the history of the new journal, with its base and the key of the cached
/// text bound. The version of the records moves once, and a start does not move it again. The
/// next update appends after the head, and a start serves every record.
#[test]
fn a_due_journal_is_pruned_behind_its_kept_revisions() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    // The octets of frames 1 to 5, which the prune drops, as the writer writes them.
    let dropped: usize = zone::journal::read(&std::fs::read(super::tests::journal(&dir)).unwrap())
        .unwrap()
        .transactions[..5]
        .iter()
        .map(|(transaction, _)| {
            let mut written = Vec::new();
            transaction.write(&mut written).unwrap();
            written.len()
        })
        .sum();
    let before = records_version(&manager).unwrap();
    let Some(crate::command::Pruned::Done {
        base,
        frames,
        octets,
    }) = prune_now(&manager)
    else {
        panic!("a prune");
    };
    assert_eq!((base, frames), (5, 5));
    assert_eq!(octets, u64::try_from(dropped).unwrap());
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
    let Some(Head::At {
        place,
        history,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head at the journal");
    };
    assert_eq!((place.sequence, header_base), (6, 5));
    let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    assert_eq!(
        history,
        history_of(&zone::journal::outline(&bytes).unwrap())
    );
    assert_eq!(manager.kept_history(&example_test()), Some(history));
    let pruned = records_version(&manager).unwrap();
    assert_ne!(pruned, before, "a prune moves the version once");
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        records_version(&manager).unwrap(),
        pruned,
        "and a start does not"
    );
    manager
        .zones()
        .submit_update(command("u7", add("g", 7)), UnixSeconds::new(500))
        .unwrap();
    for label in ["a", "e", "f", "g"] {
        assert!(serves(&live, label), "{label}");
    }
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
}

/// After a prune, a rollback to the oldest kept revision takes its files, and the zone serves
/// them, without the update after that revision.
#[test]
fn a_rollback_to_the_oldest_kept_revision_works_after_a_prune() {
    let (_dir, manager, live, _journal) = due_for_a_prune();
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { .. })
    ));
    let oldest = manager.generations.revisions()[0];
    manager
        .submit(
            crate::command::tests::command("back", Payload::Rollback { to: oldest }),
            UnixSeconds::new(700),
        )
        .unwrap();
    // The records of the oldest kept revision, and not the update after it.
    assert!(serves(&live, "e"));
    assert!(
        !serves(&live, "f"),
        "the rollback took the update after its revision away"
    );
}

/// An update that lands while the prune copies comes with the last step, so the pruned journal
/// holds it, and the head moves to it. No hold of the lock reads a journal whole.
#[cfg(debug_assertions)]
#[test]
fn an_update_during_the_copy_comes_with_the_last_step() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    crate::command::prune::journal_prune::WHOLE_UNDER_LOCK.with(|count| count.set(0));
    zone_store::journal::rewrite::READ_UNDER_LOCK.with(|read| read.set(0));
    crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|manager: &ConfigManager| {
            manager
                .zones()
                .submit_update(command("u7", add("g", 7)), UnixSeconds::new(450))
                .unwrap();
        }));
    });
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        crate::command::prune::journal_prune::WHOLE_UNDER_LOCK.with(std::cell::Cell::get),
        0,
        "a hold of the lock read a journal whole"
    );
    // The last hold reads the frame of the update three times: the delta, its append and the
    // check of the append, and nothing more.
    let frame = {
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let mut written = Vec::new();
        reading
            .transactions
            .last()
            .unwrap()
            .0
            .write(&mut written)
            .unwrap();
        u64::try_from(written.len()).unwrap()
    };
    assert_eq!(
        zone_store::journal::rewrite::READ_UNDER_LOCK.with(std::cell::Cell::get),
        3 * frame
    );
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    manager
        .zones()
        .submit_update(command("u8", add("h", 8)), UnixSeconds::new(500))
        .unwrap();
    assert!(serves(&live, "g") && serves(&live, "h"));
}

/// An update of the zone goes through while the copy of its journal runs: no lock that an
/// update takes is held around the copy. Review found a counter of whole reads that a lock
/// held around the copy alone would pass.
#[cfg(debug_assertions)]
#[test]
fn an_update_goes_through_while_the_copy_runs() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    let copying = std::sync::Arc::new(std::sync::Barrier::new(2));
    let resume = std::sync::Arc::new(std::sync::Barrier::new(2));
    let (done, landed) = std::sync::mpsc::channel();
    let pruned = std::thread::scope(|scope| {
        let pruning = scope.spawn(|| {
            let (copying, resume) = (copying.clone(), resume.clone());
            zone_store::journal::rewrite::DURING_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    copying.wait();
                    resume.wait();
                }));
            });
            prune_now(&manager)
        });
        copying.wait();
        scope.spawn(|| {
            let sent = manager
                .zones()
                .submit_update(command("u7", add("g", 7)), UnixSeconds::new(450));
            let _ = done.send(sent.is_ok());
        });
        let during = landed.recv_timeout(std::time::Duration::from_secs(20));
        resume.wait();
        let pruned = pruning.join().expect("the prune");
        (during, pruned)
    });
    assert_eq!(pruned.0, Ok(true), "the update waited for the copy");
    assert!(matches!(
        pruned.1,
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    assert!(serves(&live, "g"));
}

/// A journal cut below the end of the copy while it copies is a change under the copy: the
/// prune gives the copy up, and no copy is left.
#[test]
fn a_change_under_the_copy_gives_it_up() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &ConfigManager| {
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        }));
    });
    assert_eq!(prune_now(&manager), Some(crate::command::Pruned::Changed));
    assert!(!copy_of(&dir).exists());
}

/// A journal with a damaged frame below the end that the zone serves is no change under the
/// copy: the prune says where, keeps every octet and no copy, and puts the zone behind the
/// zones with no damage. It does not copy the journal again within the hour while the file
/// holds the same journal and no fewer octets, and each copy that finds the damage warns: at
/// 0 s, not at 60 s or 3,599 s, again at 3,600 s, and again at once after the file shrinks.
#[cfg(debug_assertions)]
#[test]
fn a_damaged_journal_waits_behind_and_is_read_once_an_hour() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let first = zone::journal::read(&bytes).unwrap().transactions[0]
        .0
        .clone();
    let mut written = Vec::new();
    first.write(&mut written).unwrap();
    // An octet of the fields of the second frame, behind its length and check.
    let second = zone::journal::Header::OCTETS + written.len();
    bytes[second + 12] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let at = std::time::Instant::now();
    let prune_at = |at: std::time::Instant| {
        await_prune_lock(&manager);
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        let ran = manager.zones().run_one_due_prune(at, false);
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        ran.map(|(_, outcome)| outcome.unwrap())
    };
    let damaged = Some(crate::command::Pruned::Damaged {
        offset: u64::try_from(second).unwrap(),
        why: zone_store::journal::Lasting::Frame(zone::journal::Damage::Checksum),
    });
    let made = || zone_store::journal::rewrite::MADE.with(std::cell::Cell::get);
    let text = "meets damage that lasts";
    let hour = std::time::Duration::from_secs(3600);
    for (later, copies, warned, found) in [
        (0, 1, 1, at),
        (60, 0, 0, at),
        (3599, 0, 0, at),
        (3600, 1, 1, at + hour),
    ] {
        let now = at + std::time::Duration::from_secs(later);
        let before = made();
        let mut ran = None;
        assert_eq!(warnings(text, || ran = prune_at(now)), warned, "{later}");
        assert_eq!(ran, damaged, "{later}");
        assert_eq!(made() - before, copies, "{later}");
        assert_eq!(
            manager.prune_damaged_at(&example_test()),
            Some(found),
            "{later}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(!copy_of(&dir).exists());
    // A file with fewer octets is read again at once.
    std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    let before = made();
    let mut ran = None;
    let now = at + hour + std::time::Duration::from_secs(1);
    assert_eq!(warnings(text, || ran = prune_at(now)), 1);
    assert_eq!((ran, made() - before), (damaged, 1));
}

/// Two zones due for a prune: `example.test` with a damaged second frame, and `other.test`,
/// each with five updates before a checkpoint, eleven generations, and one update after. The
/// prune of each drops five frames, where it reads.
fn two_zones_due_one_damaged() -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, label, last) in [
        ("u1", "a", 1),
        ("u2", "b", 2),
        ("u3", "c", 3),
        ("u4", "d", 4),
        ("u5", "e", 5),
    ] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    let address = |last: u8| [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
    for (name, owner, last) in [
        ("o1", b"\x02h1", 11),
        ("o2", b"\x02h2", 12),
        ("o3", b"\x02h3", 13),
        ("o4", b"\x02h4", 14),
        ("o5", b"\x02h5", 15),
    ] {
        manager
            .zones()
            .submit_update(
                command_other(name, update_in(OTHER, &address(last), owner)),
                UnixSeconds::new(200),
            )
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
    made(manager.zones().checkpoint(
        &other_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(301),
    ));
    generation(&manager, "note-0", note(), 310);
    for turn in 1..11_i64 {
        generation(
            &manager,
            &format!("note-{turn}"),
            crate::command::tests::replace("notes/a.md", &format!("{turn}\n")),
            310 + turn,
        );
    }
    manager
        .zones()
        .submit_update(command("u6", add("f", 6)), UnixSeconds::new(400))
        .unwrap();
    manager
        .zones()
        .submit_update(
            command_other("o6", update_in(OTHER, &address(16), b"\x02h6")),
            UnixSeconds::new(400),
        )
        .unwrap();
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    let path = journal(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let first = zone::journal::read(&bytes).unwrap().transactions[0]
        .0
        .clone();
    let mut written = Vec::new();
    first.write(&mut written).unwrap();
    bytes[zone::journal::Header::OCTETS + written.len() + 12] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    (dir, manager)
}

/// The order of the ticks over two due zones: the first tick takes `example.test`, first by
/// name, and finds its damage. The second takes `other.test`, which gives up its tick to a
/// stream of updates. The third takes `other.test` again, which gave up, before the damaged
/// zone, and prunes it. Review found the order held only by a test of `next`, with no tick that
/// reads the damage of a zone into it.
#[test]
fn a_tick_takes_a_zone_that_gave_up_before_a_damaged_one() {
    let (_dir, manager) = two_zones_due_one_damaged();
    let tick = |at: std::time::Instant, outrun: bool| {
        await_prune_lock(&manager);
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        crate::command::prune::journal_prune::OUTRUN.with(|outruns| outruns.set(outrun));
        let ran = manager.zones().run_one_due_prune(at, false);
        crate::command::prune::journal_prune::OUTRUN.with(|outruns| outruns.set(false));
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        ran.map(|(zone, outcome)| (zone, outcome.unwrap()))
    };
    let at = std::time::Instant::now();
    let first = tick(at, true);
    assert!(
        matches!(
            &first,
            Some((zone, crate::command::Pruned::Damaged { .. })) if *zone == example_test()
        ),
        "{first:?}"
    );
    let second = tick(at + std::time::Duration::from_secs(60), true);
    assert_eq!(second, Some((other_test(), crate::command::Pruned::GaveUp)));
    assert_eq!(manager.prune_waiting(&other_test()), Some((at, true)));
    let third = tick(at + std::time::Duration::from_secs(120), false);
    assert!(
        matches!(
            &third,
            Some((zone, crate::command::Pruned::Done { base: 5, .. })) if *zone == other_test()
        ),
        "{third:?}"
    );
    assert!(manager.prune_damaged_at(&example_test()).is_some());
}

/// A zone that owes the result of a change of records takes no prune, though its head is at its
/// journal: neither at the planning nor under the lock again after the copy. The journal keeps
/// every frame.
#[test]
fn a_zone_that_owes_a_result_takes_no_prune() {
    let (dir, manager, _live, _) = due_for_a_prune();
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { .. })
    ));
    let owe = |manager: &ConfigManager| {
        manager.owed.lock().unwrap().insert(
            Some(example_test()),
            crate::command::Owed::started(id("rc-1"), crate::command::Until::LaterBuild),
        );
    };
    owe(&manager);
    assert_eq!(prune_now(&manager), None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    manager.owed.lock().unwrap().clear();
    crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(owe));
    });
    assert_eq!(prune_now(&manager), Some(crate::command::Pruned::Changed));
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    manager.owed.lock().unwrap().clear();
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
}

/// The prune tries what a zone owes at its first lock, before the list of the zones: a result
/// that the ledger takes settles at the wall clock, and the journal is pruned.
#[test]
fn the_prune_tries_at_its_first_lock() {
    let (dir, manager, _live, _) = due_for_a_prune();
    manager.set_wall_clock_for_tests(|| 4242);
    let key = manager.owe_refused_change_for_tests(&example_test(), "k0");
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert!(manager.owed.lock().unwrap().is_empty());
    assert_eq!(settled_at(&manager, &key), Some(4242));
    assert_eq!(journal_frames(&dir).0, 5);
}

/// A result that the zone came to owe while the prune copied its journal is tried at the final
/// lock: one that the ledger takes settles at the wall clock and lets the prune go
/// on, and so does one whose row and command the audit took.
#[test]
fn the_prune_tries_again_at_its_final_lock() {
    for audited in [false, true] {
        let (dir, manager, _live, _) = due_for_a_prune();
        manager.set_wall_clock_for_tests(|| 4242);
        let key = std::rc::Rc::new(std::cell::RefCell::new(None));
        let owed_key = std::rc::Rc::clone(&key);
        crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| match audited {
                true => {
                    let head = manager.head(&example_test()).unwrap();
                    manager.owe_audited_change_for_tests(&example_test(), head);
                }
                false => {
                    *owed_key.borrow_mut() =
                        Some(manager.owe_refused_change_for_tests(&example_test(), "k0"));
                }
            }));
        });
        assert!(
            matches!(
                prune_now(&manager),
                Some(crate::command::Pruned::Done { base: 5, .. })
            ),
            "{audited}"
        );
        assert!(manager.owed.lock().unwrap().is_empty(), "{audited}");
        if let Some(key) = *key.borrow() {
            assert_eq!(settled_at(&manager, &key), Some(4242));
        }
        assert_eq!(journal_frames(&dir).0, 5, "{audited}");
    }
}

/// A zone that the try of the prune stops, as the ledger disagrees, is held stopped and left
/// with no read of its journal: the journal keeps every frame.
#[test]
fn the_prune_leaves_a_zone_that_its_try_stops() {
    let (dir, manager, _live, _) = due_for_a_prune();
    let key = manager.owe_refused_change_for_tests(&example_test(), "k0");
    let row = manager
        .control
        .stored_record_change(&key, UnixSeconds::new(130))
        .unwrap()
        .unwrap();
    manager
        .control
        .settle_record_change(&key, row.command(), UnixSeconds::new(125), |_| {
            state::RecordSettlement::Failed {
                status: state::ProblemStatus::new(500).unwrap(),
                problem: String::from("another writer refused it"),
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            }
        })
        .unwrap();
    let frames = journal_frames(&dir);
    crate::command::prune::journal_prune::PLANNED.with(|planned| planned.borrow_mut().clear());
    assert_eq!(prune_now(&manager), None);
    assert!(
        crate::command::prune::journal_prune::PLANNED
            .with(|planned| !planned.borrow().contains(&example_test())),
        "the journal of the stopped zone is not read"
    );
    assert!(manager.locked_for_tests(|locked| { locked.zone_book().is_stopped(&example_test()) }));
    assert!(manager.owed.lock().unwrap().is_empty());
    assert_eq!(journal_frames(&dir), frames);
}

/// A failed sync of the directory after the rename leaves the zone unsettled at the place of
/// its head, though the new file reads, so an update is refused as unsettled until the next
/// start. The ledger keeps its base. The start reads the file that the disk kept, and takes its
/// base.
#[cfg(debug_assertions)]
#[test]
fn a_failed_sync_after_the_rename_holds_the_zone_until_the_start() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("a head");
    };
    zone_store::journal::rewrite::FAIL_AT
        .with(|fail| fail.set(Some(zone_store::journal::rewrite::Fail::SyncAfterRename)));
    assert_eq!(
        prune_now(&manager),
        Some(crate::command::Pruned::Unsynced { base: 5 })
    );
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(
        manager.head(&example_test()),
        Some(Head::Unsettled { known: place })
    );
    let refused = manager
        .zones()
        .submit_update(command("u7", add("g", 7)), UnixSeconds::new(500))
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("did not settle, and the zone takes no further update"),
        "{refused}"
    );
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "f"));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
}

/// After the rename, the prune checks that the journal is the copy that it read again before
/// the head moves. A journal that is another file with the same octets, another file whose
/// frame 6 is written again with a valid checksum, the same file cut to its header, or the same
/// file with another header stops the zone in this process, with its head unsettled at its
/// place and the cached bound where it was. The prune is done, and the ledger holds the new
/// base. The next generation keeps the zone stopped, and serves none of the octets of that
/// file. A head left unsettled alone let that generation serve them.
#[cfg(debug_assertions)]
#[test]
fn a_renamed_journal_that_is_not_the_copy_stops_the_zone() {
    let other_file = |path: &std::path::Path| swap_in(path, &std::fs::read(path).unwrap());
    let rewritten = |path: &std::path::Path| swap_in(path, &rewritten_journal(path));
    let cut = |path: &std::path::Path| {
        let bytes = std::fs::read(path).unwrap();
        std::fs::write(path, &bytes[..zone::journal::Header::OCTETS]).unwrap();
    };
    let header = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[20] ^= 1;
        std::fs::write(path, bytes).unwrap();
    };
    for change in [rewritten, other_file, cut, header] {
        renamed_and_changed(
            Box::new(change),
            &zone_store::journal::rewrite::AFTER_RENAME,
        );
    }
}

/// A copy that does not read back as the copy wrote it gives the prune up before the rename:
/// the journal, the ledger and the head stay as they were, and no copy is left. The first check
/// reads the copy whole: a flipped last octet, a copy cut by its last frame, and octets after
/// its end each fail it. The check under the lock reads the frame of the update that came
/// during the copy, and a flipped last octet there fails it.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_does_not_read_back_gives_the_prune_up() {
    let flip = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(path, bytes).unwrap();
    };
    let short = |path: &std::path::Path| {
        let bytes = std::fs::read(path).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let (last, _) = reading.transactions.last().unwrap();
        let mut written = Vec::new();
        last.write(&mut written).unwrap();
        std::fs::write(path, &bytes[..bytes.len() - written.len()]).unwrap();
    };
    let after = |path: &std::path::Path| {
        let mut bytes = std::fs::read(path).unwrap();
        bytes.extend_from_slice(&[0, 0, 0]);
        std::fs::write(path, bytes).unwrap();
    };
    let changes: [(usize, zone_store::journal::rewrite::OnFile, bool); 4] = [
        (0, Box::new(flip), false),
        (0, Box::new(short), false),
        (0, Box::new(after), false),
        (1, Box::new(flip), true),
    ];
    for (at, change, during) in changes {
        let (dir, manager, _live, journal) = due_for_a_prune();
        if during {
            crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|manager: &ConfigManager| {
                    manager
                        .zones()
                        .submit_update(command("u7", add("g", 7)), UnixSeconds::new(450))
                        .unwrap();
                }));
            });
        }
        zone_store::journal::rewrite::BEFORE_CHECK
            .with(|hook| *hook.borrow_mut() = Some((at, change)));
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        let ran = manager
            .zones()
            .run_one_due_prune(std::time::Instant::now(), false);
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        let Some((zone, Err(error))) = ran else {
            panic!("{at} {during}: a prune that fails: {ran:?}");
        };
        assert_eq!(zone, example_test());
        assert!(
            error.to_string().contains("read the copy of a prune again"),
            "{error}"
        );
        let frames: Vec<u64> = (1..=if during { 7 } else { 6 }).collect();
        assert_eq!(journal_frames(&dir), (0, frames), "{at} {during}");
        assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
        let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
            panic!("{at} {during}: a head");
        };
        assert_eq!(place.sequence, if during { 7 } else { 6 });
        assert!(!copy_of(&dir).exists(), "{at} {during}");
    }
}

/// The first check of the copy reads it whole outside the lock of the applier: while it waits,
/// an update of another zone and one of the zone itself both go through, and the second comes
/// with the last step. No hold of the lock reads a journal or the copy whole.
#[cfg(debug_assertions)]
#[test]
fn an_update_goes_through_while_the_copy_is_checked() {
    let (dir, manager, live, _journal) = due_for_a_prune();
    add_other(&manager);
    let checking = std::sync::Arc::new(std::sync::Barrier::new(2));
    let resume = std::sync::Arc::new(std::sync::Barrier::new(2));
    let (done, landed) = std::sync::mpsc::channel();
    let pruned = std::thread::scope(|scope| {
        let pruning = scope.spawn(|| {
            let (checking, resume) = (checking.clone(), resume.clone());
            zone_store::journal::rewrite::BEFORE_CHECK.with(|hook| {
                *hook.borrow_mut() = Some((
                    0,
                    Box::new(move |_: &std::path::Path| {
                        checking.wait();
                        resume.wait();
                    }),
                ));
            });
            crate::command::prune::journal_prune::WHOLE_UNDER_LOCK.with(|count| count.set(0));
            let pruned = prune_now(&manager);
            let whole =
                crate::command::prune::journal_prune::WHOLE_UNDER_LOCK.with(std::cell::Cell::get);
            (pruned, whole)
        });
        checking.wait();
        scope.spawn(|| {
            let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 31];
            let other = manager.zones().submit_update(
                command_other("o1", update_in(OTHER, &address, b"\x02h1")),
                UnixSeconds::new(460),
            );
            let own = manager
                .zones()
                .submit_update(command("u7", add("g", 7)), UnixSeconds::new(460));
            let _ = done.send((other.is_ok(), own.is_ok()));
        });
        let during = landed.recv_timeout(std::time::Duration::from_secs(20));
        resume.wait();
        let pruned = pruning.join().expect("the prune");
        (during, pruned)
    });
    assert_eq!(pruned.0, Ok((true, true)), "an update waited for the check");
    assert!(matches!(
        pruned.1.0,
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(
        pruned.1.1, 0,
        "a hold of the lock read a journal or the copy whole"
    );
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
    assert!(serves(&live, "g"));
    manager
        .zones()
        .submit_update(command("u8", add("h", 8)), UnixSeconds::new(500))
        .unwrap();
    assert!(serves(&live, "h"));
}

/// A failed rename gives the copy up: the journal, the ledger and the head stay as they were,
/// and no copy is left. A ledger that does not take the new base after the rename leaves the
/// file pruned and the head moved, and the next start takes the base.
#[cfg(debug_assertions)]
#[test]
fn a_failure_at_the_rename_or_the_ledger_keeps_each_part_whole() {
    let (dir, manager, _live, journal) = due_for_a_prune();
    let head = manager.head(&example_test());
    zone_store::journal::rewrite::FAIL_AT
        .with(|fail| fail.set(Some(zone_store::journal::rewrite::Fail::Rename)));
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    let Some((_, Err(error))) = ran else {
        panic!("a rename that fails: {ran:?}");
    };
    assert!(
        error.to_string().contains("a step that fails for a test"),
        "{error}"
    );
    assert_eq!(
        zone_store::journal::rewrite::FAIL_AT.with(std::cell::Cell::get),
        None,
        "the rename took the failure"
    );
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
    assert_eq!(manager.head(&example_test()), head);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    assert!(!copy_of(&dir).exists());

    crate::command::prune::journal_prune::RECORD_FAILS.with(|fails| fails.set(true));
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    assert_eq!(journal_frames(&dir), (5, vec![6]));
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { header_base: 5, .. })
    ));
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 5);
}

/// A backup that holds the lock of the prune, a ledger that does not read, and a file whose
/// base breaks the rule of the header base each leave the journal, the ledger and the head as
/// they are, with no copy.
#[test]
fn a_held_lock_an_unread_ledger_or_a_broken_base_prunes_nothing() {
    let (dir, manager, _live, id) = due_for_a_prune();
    let before = std::fs::read(journal(&dir)).unwrap();
    let head = manager.head(&example_test());
    let unchanged = |manager: &ConfigManager| {
        assert_eq!(std::fs::read(super::tests::journal(&dir)).unwrap(), before);
        assert_eq!(manager.control.journal(id).unwrap().unwrap().base, 0);
        assert_eq!(manager.head(&example_test()), head);
        assert!(!copy_of(&dir).exists());
    };
    let backup = state::prune_lock::PruneLock::share(&dir.path().join("state"))
        .unwrap()
        .expect("made");
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(ran.is_none(), "{ran:?}");
    drop(backup);
    unchanged(&manager);
    crate::command::prune::journal_prune::LEDGER_FAILS.with(|fails| fails.set(true));
    let ran = prune_now(&manager);
    crate::command::prune::journal_prune::LEDGER_FAILS.with(|fails| fails.set(false));
    assert_eq!(ran, None);
    unchanged(&manager);
    // The same base as the ledger, with another checksum.
    header_changed(&dir, |header| header.base_checksum[0] ^= 1);
    let broken = std::fs::read(journal(&dir)).unwrap();
    assert_eq!(prune_now(&manager), None);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), broken);
    assert_eq!(manager.control.journal(id).unwrap().unwrap().base, 0);
}

/// A revision whose entry on the disk does not read stops the tick: its floor can hold the
/// base back. Here each revision from before the checkpoint holds it at 0, and none of them
/// reads. Review found the errors of the listing passed over, and then the hook of the test
/// failing before the listing.
#[test]
fn a_revision_that_does_not_read_stops_the_prune() {
    let (dir, manager, _live, _journal) = checkpointed_then(2);
    let before: Vec<Revision> = manager
        .generations
        .revisions()
        .into_iter()
        .filter(|revision| {
            manager
                .recorded_generation(*revision)
                .ok()
                .flatten()
                .is_some_and(|record| {
                    !record
                        .journals
                        .iter()
                        .any(|marks| marks.zone == "example-test")
                })
        })
        .collect();
    let last = *before.last().expect("revisions before the checkpoint");
    for revision in &before {
        let row = manager
            .control
            .by_revision(Revision::new((*revision).value()))
            .unwrap()
            .unwrap();
        assert_ne!(row.state, CommandState::Failed);
    }
    let hook = crate::generation::ListingHook::set(&crate::generation::FAIL_LISTING, last.value());
    let ran = prune_now(&manager);
    drop(hook);
    assert_eq!(ran, None);
    assert_eq!(journal_frames(&dir), (0, vec![1, 2, 3, 4, 5, 6]));
}

/// A zone keeps its place in the order of the prunes across a tick that a gate closes: the
/// moment it became due stays. Review found the order forgotten for a gate that closed once.
#[test]
fn a_closed_gate_keeps_the_place_of_a_due_zone() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    // Updates wait, so the due zone gives way, and the tick notes when it became due.
    assert_eq!(prune_with(&manager, true), None);
    let (since, gave_up) = manager.prune_waiting(&example_test()).unwrap();
    assert!(!gave_up);
    let pending = journal(&dir).with_file_name("pending.jnl");
    std::fs::write(&pending, b"").unwrap();
    assert_eq!(prune_with(&manager, true), None);
    assert_eq!(manager.prune_waiting(&example_test()), Some((since, false)));
    std::fs::remove_file(&pending).unwrap();
    assert_eq!(prune_with(&manager, true), None);
    assert_eq!(manager.prune_waiting(&example_test()), Some((since, false)));
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { .. })
    ));
    assert_eq!(manager.prune_waiting(&example_test()), None);
}

/// The start deletes the copy of a prune in every directory of a zone, a zone that it stops
/// included, and never the `updates.jnl.new` of a replacement.
#[test]
fn the_start_deletes_the_copy_of_a_prune_in_every_zone() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    std::fs::write(copy_of(&dir), b"left by a crash").unwrap();
    let new = journal(&dir).with_file_name("updates.jnl.new");
    std::fs::write(&new, b"a replacement").unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert!(!copy_of(&dir).exists());
    assert!(new.exists());
}
