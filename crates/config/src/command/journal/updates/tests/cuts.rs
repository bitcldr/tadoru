//! The cut of a journal through the applier, at its point and across a start.

use super::*;

/// After a restart, a journal cut back to its header holds no transaction whose serial the
/// update could compare, and the ledger still knows its highest sequence. It is refused as
/// lost.
#[cfg(debug_assertions)]
#[test]
fn a_journal_cut_to_its_header_is_refused_by_the_ledger() {
    let (dir, manager, _live) = serving();
    let header_only = {
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let (_, length) = Header::read(&bytes).unwrap();
        bytes[..length].to_vec()
    };
    std::fs::write(journal(&dir), &header_only).unwrap();
    manager.heads.lock().unwrap().clear();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .expect_err("the ledger knows sequence 1");
    assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
    assert!(transactions(&dir).is_empty());
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A header cut short of a remake that the ledger records out of place stays as it is after a
/// generation. The next start moves it aside, as it does today.
#[test]
fn a_generation_leaves_a_header_cut_short_of_an_anchored_zone() {
    let (dir, _remake, ledger) = remade(false, |zones, _, _| {
        std::fs::write(zones.join("example-test").join(FILE), b"TAD").unwrap();
    });
    drop(ledger);
    generation(&stopped(&dir), "after-the-remake", note_at("after"), 300);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), b"TAD");
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert!(!journal(&dir).exists());
}

/// A zone stopped for a damaged tail after its freeze takes no thaw, no freeze and no remake,
/// and a cut at the freeze passes every check. So the refusal of its hand edit names that cut,
/// and no backup.
#[test]
fn a_stopped_zone_whose_journal_ends_in_a_freeze_names_the_cut() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
    );
    let text = refused_edit(&manager, "dead-end", edit);
    assert!(
        text.contains("tadoru zone journal cut example-test") && !text.contains("backup"),
        "{text}"
    );
}

/// A frozen zone stopped for a damaged tail after its freeze comes back by a cut at the freeze:
/// the cut keeps the freeze, the next start finds the zone frozen at its files, and the thaw
/// takes an edit. A cut below the freeze, and a remake, would drop it, and are refused.
#[test]
fn a_cut_at_the_freeze_brings_a_damaged_frozen_zone_back() {
    let (dir, manager, _live, frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    drop(manager);

    let below = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), Some(frozen.sequence - 1))
        .map(drop)
        .expect_err("a cut below the freeze drops it");
    assert!(below.to_string().contains("would drop it"), "{below}");
    let remake = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a remake drops the freeze");
    assert!(
        remake.to_string().contains("remake would drop it"),
        "{remake}"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut at the freeze");
    };
    assert_eq!(cut.at(), frozen.sequence);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        example_served(&live).frozen().map(|now| now.sequence),
        Some(frozen.sequence)
    );
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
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
            UnixSeconds::new(600),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert!(holds_new(&live));
    assert_eq!(example_served(&live).frozen(), None);
}

/// A cut that keeps the freeze that a thaw of the running generation follows would end the wait
/// for that thaw with no thaw, so it is refused, and the wait stays for the start.
#[test]
fn a_cut_at_a_freeze_that_a_thaw_waits_for_is_refused() {
    let (dir, manager, _live, frozen) = frozen_serving();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    let crate::command::Thaw::Unfinished { .. } = manager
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
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let error = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), None)
        .map(drop)
        .expect_err("the cut would end the wait with no thaw");
    assert!(
        error.to_string().contains("waits to be appended"),
        "{error}"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
}

/// A cut of the zone that keeps the thaw holds it under the id of the cut, which the ledger
/// links to the journal of the thaw: the wait ends, and a change of the configuration goes
/// through.
#[test]
fn a_cut_that_keeps_the_thaw_ends_the_wait() {
    let (dir, frozen) = thaw_not_appended();
    let (manager, _live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    drop(manager);
    let mut damaged = std::fs::read(journal(&dir)).unwrap();
    let mut frame = Vec::new();
    Transaction::freeze(frozen.sequence + 2, Serial::new(1), 1, [7; 16])
        .write(&mut frame)
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    damaged.extend_from_slice(&frame);
    std::fs::write(journal(&dir), &damaged).unwrap();
    assert!(matches!(
        cut_at(&dir, Some(frozen.sequence + 1), "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        reading.transactions.last().unwrap().0,
        thaw_of(frozen, frozen.serial.plus(1).value()).transaction(),
        "the cut keeps the thaw"
    );
    let manager = stopped(&dir);
    assert_eq!(manager.zones().waiting_thaw().unwrap(), None);
    manager
        .submit(
            crate::command::tests::command("later", note()),
            UnixSeconds::new(600),
        )
        .expect("the wait ends");
}

/// A torn frame after the freeze is the torn append of the thaw: the start cuts it, then
/// appends the thaw.
#[test]
fn the_start_cuts_a_torn_thaw_and_appends_it() {
    let (dir, frozen) = thaw_not_appended();
    let mut frame = Vec::new();
    thaw_of(frozen, frozen.serial.plus(1).value())
        .transaction()
        .write(&mut frame)
        .unwrap();
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    bytes.extend_from_slice(&frame[..frame.len() / 2]);
    std::fs::write(journal(&dir), bytes).unwrap();
    let (_manager, live, recovered) = started(&dir);
    assert_eq!(recovered.thawed, [example_test()]);
    assert!(holds_new(&live));
    assert!(example_served(&live).stopped().is_none());
}

/// A remake and a cut of a frozen journal are refused, because each would drop the freeze and
/// thaw the zone without a thaw: a listed zone at its files, which a remake takes, and a damaged
/// journal, which a cut takes. The journal stays byte for byte. A frozen zone whose journal goes
/// missing makes no journal again at an update either.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_journal_takes_no_remake_and_no_cut() {
    // A listed zone whose journal ends in a freeze, at its files.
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
    let mut change = Transaction::freeze(1, Serial::new(1), 1, [5; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(2);
    made.append(&change).unwrap();
    made.append(&Transaction::freeze(
        2,
        Serial::new(2),
        1_791_374_400,
        [6; 16],
    ))
    .unwrap();
    drop(made);
    // The ledger loses the table of the highest places, as a rename loses it, and gets it
    // back at the drop.
    let lost = manager.control.lose_table_for_tests("journal_highest");
    generation_of_files(&manager, "note", note(), 250);
    drop(lost);
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let error = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a frozen journal takes no remake");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);

    // A damaged frame after the freeze, which the start stops for, and a cut before it.
    let mut damaged = bytes.clone();
    let mut frame = Vec::new();
    Transaction::freeze(3, Serial::new(2), 1, [7; 16])
        .write(&mut frame)
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0xff;
    damaged.extend_from_slice(&frame);
    std::fs::write(journal(&dir), &damaged).unwrap();
    let error = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), Some(1))
        .map(drop)
        .expect_err("a frozen journal takes no cut");
    assert!(error.to_string().contains("freeze"), "{error}");
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), damaged);

    // A missing journal of a frozen zone is not made again by an update.
    let (dir, manager, _live) = serving();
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
            UnixSeconds::new(300),
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    assert!(
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(310))
            .is_err()
    );
    assert!(!journal(&dir).exists(), "no journal made again");
}

/// A cut below the head mark moves the head to the cut journal. The head mark is
/// above the point of the cut, so its pair does not count and the cut need not hold it. The
/// base stays the floor, the parent's base in the journal cut, so base and head name two
/// journals. A restart, an update, the next generation and another restart read them so.
#[cfg(debug_assertions)]
#[test]
fn a_cut_below_the_head_mark_moves_the_marks() {
    let (dir, manager, _live) = serving();
    for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201), ("u3", "c", 202)] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(at))
            .unwrap();
    }
    generation(&manager, "n1", note_at("one"), 250);
    let parent = running_marks(&manager);
    assert_eq!(parent.head.sequence, 3);
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 1,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    let checksum = kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    let marks = running_marks(&manager);
    assert_eq!(marks.base, parent.base);
    assert_eq!(
        marks.head,
        crate::generation::JournalMark {
            journal: cut.id.octets(),
            sequence: 1,
            checksum,
        }
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(serves(&live, "a") && !serves(&live, "b"));
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), UnixSeconds::new(400))
        .unwrap();
    generation(&manager, "n3", note_at("three"), 450);
    let marks = running_marks(&manager);
    assert_eq!(marks.base, parent.base);
    assert_eq!(
        (marks.head.journal, marks.head.sequence),
        (cut.id.octets(), 2)
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "d"));
}

/// A cut that holds fewer frames than its point is lost, so the generation keeps the parent's
/// marks. The cut at 2 holds frame 1 alone, and the point of the cut, the ledger and
/// the head of this process know sequence 2. Each mark of the parent is held, so only the lost
/// rule keeps the marks off the cut.
#[cfg(debug_assertions)]
#[test]
fn a_cut_short_of_its_point_keeps_the_marks() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "n1", note_at("one"), 250);
    let parent = running_marks(&manager);
    // A start replays the journal onto the files, and the zone takes updates again.
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(260))
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 2,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n2", note_at("two"), 300);
    assert_eq!(running_marks(&manager), parent);
    // The start reads the cut as lost too.
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
}

/// A cut of a journal that no generation marks takes the first marking from its floor:
/// the base is the anchor, the header base of the journal made under the parent,
/// and the head is the last frame of the cut.
#[cfg(debug_assertions)]
#[test]
fn a_cut_of_an_unmarked_journal_is_marked_from_its_floor() {
    let (dir, manager, _live) = serving();
    for (name, label, at) in [("u1", "a", 200), ("u2", "b", 201)] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(at))
            .unwrap();
    }
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 1, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 1,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    let checksum = kept.append(&reading.transactions[0].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    generation(&manager, "n1", note_at("one"), 300);
    let marks = running_marks(&manager);
    assert_eq!(
        marks.base,
        crate::generation::JournalMark {
            journal: first.octets(),
            sequence: 0,
            checksum: [0; 32],
        }
    );
    assert_eq!(
        marks.head,
        crate::generation::JournalMark {
            journal: cut.id.octets(),
            sequence: 1,
            checksum,
        }
    );
}

/// A header cut short of a remake that the ledger does not record in place is a create that
/// did not finish: the start moves it aside, whatever the marks, and the marked zone then
/// serves its files until the next update makes its journal again. In place, it does not read,
/// and the zone is stopped.
#[test]
fn a_header_cut_short_moves_aside_unless_its_journal_is_in_place() {
    let short = |zones: &std::path::Path, header: &Header, _: &[u8]| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let directory = zones.join(header.zone.as_str());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(FILE), &bytes[..20]).unwrap();
    };
    // The zone is marked, so once the header is moved aside its journal is missing. It is not
    // lost, so the zone serves its files until the next update makes the journal again, as
    // the next start reads it too.
    let (dir, _, _ledger) = remade(false, short);
    let (_manager, _live, replayed) = restarted(&dir);
    let torn = journal(&dir).with_file_name(format!("{FILE}.torn"));
    assert!(torn.exists() && !journal(&dir).exists());
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("makes it again"));
    let (_manager, _live, again) = restarted(&dir);
    assert!(again.stopped.is_empty(), "{:?}", again.stopped);
    assert_eq!(again.at_files, replayed.at_files, "the next start agrees");

    let (dir, _, _ledger) = remade(true, short);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("cut short"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(journal(&dir).exists(), "the file stays");
}

/// The count of a remake reads the pairs that the lost rule reads. For a cut, the
/// point of the cut counts: journal 1 holds 1 to 3, a generation marks its head at 1, and a
/// cut at 2 that holds 1 and 2 goes missing, so 2 known transactions are gone. For a remake
/// whose journal knows sequence 2, a pair of the journal behind the remake does not count.
#[cfg(debug_assertions)]
#[test]
fn the_count_of_a_remake_reads_the_cut_point_and_no_pair_behind_a_remake() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "n1", note_at("one"), 250);
    drop(manager);
    let (manager, _live, _replayed) = restarted(&dir);
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(260))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(261))
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let first = reading.header.id;
    let cut = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut { at: 2, from: first }),
    };
    manager
        .control
        .record_replacement(
            cut.id.octets(),
            "example-test",
            0,
            [0; 32],
            revision,
            state::Replacement::Cut {
                from: first.octets(),
                at: 2,
            },
            state::FreezeRead::Unread,
        )
        .unwrap();
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut kept = Journal::create(&zones, &cut).unwrap();
    kept.append(&reading.transactions[0].0).unwrap();
    kept.append(&reading.transactions[1].0).unwrap();
    drop(kept);
    manager.control.record_in_place(cut.id.octets()).unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let RemakeDecision::Remake(remake) = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .unwrap()
    else {
        panic!("a remake of the missing cut is decided");
    };
    assert_eq!(remake.from, Some(cut.id.octets()));
    assert_eq!(remake.gone, Gone::PastTheFloor { count: 2 });

    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let first = ledger.replacement(remake).unwrap();
    let Some(state::Replacement::Remake { from: Some(first) }) = first else {
        panic!("the remake replaces journal 1");
    };
    let highest = |journal: [u8; 16], sequence: u64| {
        ledger
            .lock_for_tests()
            .execute(
                &format!(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, {sequence})
                     ON CONFLICT (journal) DO UPDATE SET sequence = {sequence}"
                ),
                [journal.as_slice()],
            )
            .unwrap();
    };
    highest(remake, 2);
    highest(first, 9);
    drop(ledger);
    let RemakeDecision::Remake(decided) = stopped(&dir)
        .stopped()
        .decide_remake(&example_test())
        .unwrap()
    else {
        panic!("a remake of the lost remake is decided");
    };
    assert_eq!(decided.from, Some(remake));
    assert_eq!(decided.gone, Gone::PastTheFloor { count: 2 });
}

/// A cut keeps no frame that the start stops the zone for again: a whole transaction that does
/// not replay, or a frame whose checksum differs from the head mark of the revision.
/// The point is the frame before it, and a point past it is refused and names it. The cut
/// journal then starts and takes updates.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_no_frame_that_does_not_replay_or_differs_from_its_mark() {
    for (case, bad) in [("does not replay", 4), ("differs from a mark", 3)] {
        let (dir, first) = three("whole");
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let frames: Vec<Transaction> = reading
            .transactions
            .iter()
            .map(|(transaction, _)| transaction.clone())
            .collect();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut again = Journal::create(&zones, &reading.header).unwrap();
        for transaction in &frames[..usize::try_from(bad).unwrap() - 1] {
            again.append(transaction).unwrap();
        }
        // Frame 3 again, at 4 with serials that do not follow, or at 3 at another time.
        let mut wrong = frames[2].clone();
        wrong.sequence = bad;
        match case {
            "does not replay" => {
                wrong.serial_before = wrong.serial_before.plus(7);
                wrong.serial_after = wrong.serial_after.plus(7);
            }
            _ => wrong.time += 1,
        }
        again.append(&wrong).unwrap();
        drop(again);
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), None).unwrap()
        else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!(
            (cut.from(), cut.at(), cut.gone()),
            (first, bad - 1, 1),
            "{case}"
        );
        let error = manager
            .stopped()
            .decide_cut(&example_test(), Some(bad))
            .expect_err("past the last good frame");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        let words = format!("transaction {bad} {case}");
        assert!(error.to_string().contains(&words), "{case}: {error}");
        drop(manager);
        cut_starts_and_takes_updates(&dir, bad - 1, case);
    }
}

/// The first bad frame is the first in the order of the journal, whatever makes it bad: a frame
/// 2 that does not replay comes before a frame 3 that differs from the head mark. The cut folds
/// the frames before the first that differs, and the fold gives the error of the walk of the
/// frames one by one.
#[cfg(debug_assertions)]
#[test]
fn a_cut_names_the_first_bad_frame_in_the_order_of_the_journal() {
    let (dir, first) = three("whole");
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
    let mut frames: Vec<Transaction> = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    frames[1].serial_before = frames[1].serial_before.plus(7);
    frames[1].serial_after = frames[1].serial_after.plus(7);
    frames[2].time += 1;
    std::fs::remove_file(journal(&dir)).unwrap();
    let mut again = Journal::create(&zones, &reading.header).unwrap();
    for transaction in &frames {
        again.append(transaction).unwrap();
    }
    drop(again);
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), None).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.from(), cut.at(), cut.gone()), (first, 1, 2));
    let error = manager
        .stopped()
        .decide_cut(&example_test(), Some(3))
        .expect_err("past the first bad frame");
    assert!(
        error.to_string().contains("transaction 2 does not replay"),
        "{error}"
    );
}

/// A run that breaks a rule and mends it is good for a cut too, as for a start, where the whole
/// prefix that the cut keeps folds. The cut keeps frames 1 to 3 of [`mended_four`] and drops
/// frame 4: the walk one by one cut at 1. A point inside the repair, at 2, is refused, because
/// the prefix up to it ends at the break. The cut is made, whole or after a crash past its step
/// 2 and a second run, and a start serves the mended zone: the alias at `a`, and no address
/// there.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_a_run_that_breaks_a_rule_and_mends_it() {
    for last in [5, 2] {
        let case = format!("the cut through step {last}");
        let (dir, first) = mended_four();
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), None).unwrap()
        else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!((cut.from(), cut.at(), cut.gone()), (first, 3, 1), "{case}");
        let error = manager
            .stopped()
            .decide_cut(&example_test(), Some(2))
            .expect_err("a point inside the repair");
        assert!(
            error
                .to_string()
                .contains("transaction 2 of zone example-test does not replay"),
            "{case}: {error}"
        );
        drop(manager);
        assert!(matches!(
            cut_at(&dir, None, "cut-1", last),
            CutDecision::Cut(_)
        ));
        if last < 5 {
            let finished = cut_at(&dir, None, "cut-2", 5);
            assert!(
                matches!(finished, CutDecision::Finished { at: 3, .. }),
                "{case}: {finished:?}"
            );
        }
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{case}: {:?}",
            replayed.stopped
        );
        assert_eq!(replayed.replayed, [(example_test(), 3)], "{case}");
        let a = dns_proto::Name::from_text("a.example.test").unwrap();
        let served = live.load();
        let zone = served
            .zones
            .iter()
            .find(|zone| zone.id() == &example_test())
            .unwrap();
        assert!(
            matches!(
                zone.look_up(&a, dns_proto::RecordType::A),
                zone::Found::Alias(_)
            ),
            "{case}: a is the alias"
        );
        assert!(
            zone.holds()
                .all(|record| record.name != a
                    || record.record_type() == dns_proto::RecordType::CNAME),
            "{case}: a holds no address"
        );
    }
}

/// The last whole frame counts where nothing else knows it: a journal of a zone that no
/// revision marks, damaged after frame 2, whose highest sequences the ledger lost. A cut at 1
/// drops frame 2.
#[cfg(debug_assertions)]
#[test]
fn the_last_whole_frame_alone_gives_the_count() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DELETE FROM journal_highest")
        .unwrap();
    let CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&example_test(), Some(1))
        .unwrap()
    else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.gone()), (1, 1));
}

/// A cut of a zone that the start stopped reads the zone at its files. The stopped zone of the
/// live set keeps its name alone, and no frame replays onto it. Frames 1 and 2 replay onto the
/// files, and frame 3 is damaged.
#[test]
fn a_cut_of_a_stopped_zone_starts_from_its_files() {
    let (dir, manager, _live) = serving();
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let held = live.load();
    let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
    let zone = zone.expect("the zone, stopped");
    assert_eq!((zone.stopped().is_some(), zone.records()), (true, 0));
    let CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&example_test(), Some(2))
        .unwrap()
    else {
        panic!("a cut is decided");
    };
    assert_eq!(cut.at(), 2);
}

/// The cut keeps the header base of the file where the floor is above it. A real generation
/// marks no base above the header base, because only a prune or a base transaction moves it,
/// and neither is built. So the files of the zone are made to hold transaction 1, as the export
/// of the zone after it, and the running record is marked at 1 and 3. Frame 2 replays onto
/// those files, and frame 3 is damaged, so the point is 2.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_the_header_base_where_the_floor_is_above_it() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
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
        .export();
    for (name, label, last) in [("u2", "b", 2), ("u3", "c", 3)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(210))
            .unwrap();
    }
    let records = crate::command::tests::replace("zones/example-test/records.zone", &after_one);
    generation(&manager, "records", records, 250);
    let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let manager = stopped(&dir);
    let checksum = |n: usize| reading.transactions[n].1;
    set_marks(&manager, first, (1, checksum(0)), (3, checksum(2)));
    let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), None).unwrap() else {
        panic!("a cut is decided");
    };
    assert_eq!(
        (
            cut.from(),
            cut.at(),
            cut.base(),
            cut.base_checksum(),
            cut.gone()
        ),
        (first, 2, 0, [0; 32], 1)
    );
}

/// A cut is decided at the last whole frame of the file where no point is given: the frame
/// before the damage, or the last frame of a journal that ends short. It keeps the
/// header base of the current journal, counts the known transactions past its point, and
/// names the commands that wait for the zone. A row with no zone takes the zone of the header
/// of its file, and its base matches the header, so the check of the base passes it.
#[cfg(debug_assertions)]
#[test]
fn a_cut_is_decided_at_the_last_whole_frame_and_counts_what_it_drops() {
    for (case, at, point, gone) in [
        ("damaged", None, 2, 1),
        ("short", None, 2, 1),
        ("damaged", Some(1), 1, 2),
        ("damaged", Some(0), 0, 3),
        ("no zone", None, 2, 1),
        ("waiting", None, 2, 1),
    ] {
        let (dir, first) = three(match case {
            "short" => case,
            _ => "damaged",
        });
        let manager = stopped(&dir);
        if case == "no zone" {
            manager
                .control
                .lock_for_tests()
                .execute(
                    "UPDATE journals SET zone = NULL WHERE journal = ?1",
                    [first.as_slice()],
                )
                .unwrap();
        }
        if case == "waiting" {
            for (name, zone) in [("u0", "example-test"), ("u8", "other-test")] {
                manager
                    .control
                    .record_without_revision(
                        &id(name),
                        &origin(),
                        &tadoru_core::Acting::server(),
                        "update",
                        &[zone],
                        UnixSeconds::new(260),
                    )
                    .unwrap();
            }
        }
        let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), at).unwrap()
        else {
            panic!("{case}: a cut is decided");
        };
        let revision = manager.generations.current().unwrap().unwrap();
        assert_eq!(
            (
                cut.zone().clone(),
                cut.revision(),
                cut.from(),
                cut.base(),
                cut.base_checksum()
            ),
            (example_test(), revision, first, 0, [0; 32]),
            "{case}"
        );
        assert_eq!((cut.at(), cut.gone()), (point, gone), "{case}");
        let waiting = match case {
            "waiting" => vec![id("u0")],
            _ => Vec::new(),
        };
        assert_eq!(cut.waiting(), waiting.as_slice(), "{case}");
    }
}

/// A cut is refused, and names the remake, for a zone with no anchor, a missing file, a file
/// whose header does not read, a file that holds another journal or a journal of another zone,
/// a header base that the ledger does not keep, a file that does not hold the floor, a bad
/// frame below the floor, and a point below the floor. A point past the last whole
/// frame names that frame, or the base where no frame is whole. A row with no zone whose file
/// names another zone, and a zone that the start does not stop for its journal, are refused
/// with no remake, because the remake refuses them too: a journal that replays, and one missing
/// that the next update makes again. The refusals that every journal command shares hold too,
/// such as a `pending.jnl`.
#[cfg(debug_assertions)]
#[test]
fn a_cut_is_refused_where_its_journal_or_its_point_cannot_take_it() {
    let header = |zone: &str, id: [u8; 16], base: u64, base_checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new(zone).unwrap(),
        id: zone::journal::JournalId::new(id),
        base,
        base_checksum,
        replacement: None,
    };
    let write = |dir: &tempfile::TempDir, header: Header| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        std::fs::write(journal(dir), &bytes).unwrap();
    };
    for (case, at, words) in [
        ("no anchor", None, "has no anchor"),
        ("missing", None, "has no journal file"),
        ("header", None, "does not read"),
        ("other journal", None, "and the current journal is"),
        ("other zone", None, "holds a journal of zone other-test"),
        ("no zone", None, "stands in place of the journal"),
        ("base", None, "which its files start from"),
        ("base below the ledger", None, "the ledger keeps base 2"),
        ("base checksum", None, "holds base 2 with another checksum"),
        ("mark below the base", None, "below the base 2 of the file"),
        ("floor", None, "which its files start from"),
        ("bad below the floor", None, "differs from a mark"),
        ("below the floor", Some(1), "is below the floor"),
        ("no frame", Some(3), "no whole frame past its base 2"),
        ("past the last", Some(3), "whole frames up to transaction 2"),
        ("pending", None, "pending.jnl"),
        ("replays", Some(1), "does not stop it"),
        ("missing and empty", None, "serves its files"),
    ] {
        let (dir, first) = match case {
            "no anchor"
            | "below the floor"
            | "no frame"
            | "missing and empty"
            | "base"
            | "base below the ledger"
            | "base checksum"
            | "mark below the base" => {
                let (dir, manager, _live) = serving();
                let mut made_id = [0; 16];
                if case != "no anchor" {
                    // A journal in place, made under the running revision, whose base in the
                    // ledger is the anchor and the floor. Where that base is 2, the ledger
                    // knows sequence 5, so the journal is lost.
                    let (row, file) = match case {
                        "below the floor" | "no frame" | "mark below the base" => {
                            ((2, [7; 32]), (2, [7; 32]))
                        }
                        "base" => ((0, [0; 32]), (2, [7; 32])),
                        "base below the ledger" => ((2, [7; 32]), (1, [6; 32])),
                        "base checksum" => ((2, [7; 32]), (2, [8; 32])),
                        _ => ((0, [0; 32]), (0, [0; 32])),
                    };
                    let made = header("example-test", new_id().octets(), file.0, file.1);
                    let revision = manager.generations.current().unwrap().unwrap();
                    let journal_id = made.id.octets();
                    manager
                        .control
                        .record_journal(journal_id, "example-test", row.0, row.1, revision)
                        .unwrap();
                    let zones = dir.path().join("state").join(crate::ZONES_DIR);
                    drop(Journal::create(&zones, &made).unwrap());
                    manager.control.record_in_place(journal_id).unwrap();
                    if row.0 == 2 {
                        manager
                            .control
                            .lock_for_tests()
                            .execute(
                                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, 5)",
                                [journal_id.as_slice()],
                            )
                            .unwrap();
                    }
                    made_id = journal_id;
                }
                (dir, made_id)
            }
            "replays" => three("whole"),
            _ => three("damaged"),
        };
        let manager = stopped(&dir);
        match case {
            "missing" | "missing and empty" => std::fs::remove_file(journal(&dir)).unwrap(),
            "header" => std::fs::write(journal(&dir), b"not a journal").unwrap(),
            "other journal" => write(&dir, header("example-test", new_id().octets(), 0, [0; 32])),
            "other zone" => write(&dir, header("other-test", new_id().octets(), 0, [0; 32])),
            "no zone" => {
                manager
                    .control
                    .lock_for_tests()
                    .execute(
                        "UPDATE journals SET zone = NULL WHERE journal = ?1",
                        [first.as_slice()],
                    )
                    .unwrap();
                write(&dir, header("other-test", first, 0, [0; 32]));
            }
            // A base mark at frame 2 with another checksum, so the file does not hold the
            // floor. Or a base mark at frame 2 and a head mark at frame 1 with another
            // checksum, a bad frame below the floor.
            "floor" | "bad below the floor" => {
                let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
                let at = |n: usize| reading.transactions[n].1;
                match case {
                    "floor" => set_marks(&manager, first, (2, [9; 32]), (3, [9; 32])),
                    _ => set_marks(&manager, first, (2, at(1)), (1, [9; 32])),
                }
            }
            "pending" => {
                let directory = journal(&dir).parent().unwrap().to_path_buf();
                std::fs::write(directory.join("pending.jnl"), b"").unwrap();
            }
            // Marks at the base 2 and below it, at 1, which the file does not hold.
            "mark below the base" => set_marks(&manager, first, (2, [7; 32]), (1, [9; 32])),
            _ => {}
        }
        let error = manager
            .stopped()
            .decide_cut(&example_test(), at)
            .expect_err("refused");
        assert!(
            matches!(error, JournalCommandError::Refused(_)),
            "{case}: {error}"
        );
        let error = error.to_string();
        assert!(error.contains(words), "{case}: {error}");
        let remake = !matches!(
            case,
            "past the last" | "no frame" | "pending" | "replays" | "missing and empty" | "no zone"
        );
        assert_eq!(
            error.contains("tadoru zone journal remake example-test"),
            remake,
            "{case}: {error}"
        );
    }
}

/// A read of the ledger that fails inside the reading of the start decides no cut, and
/// answers it as unreadable, with the reason that the start gives.
#[cfg(debug_assertions)]
#[test]
fn a_ledger_that_fails_inside_the_reading_of_the_start_decides_no_cut() {
    let (dir, _) = three("short");
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journal_highest")
        .unwrap();
    let error = manager
        .stopped()
        .decide_cut(&example_test(), None)
        .expect_err("the ledger cannot say");
    assert!(
        matches!(error, JournalCommandError::Unreadable(_)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("cannot say where the journal ends"),
        "{error}"
    );
}

/// A cut that an earlier run left past step 2 is finished first, and nothing is left to do:
/// a `.new` goes into place, and a file in place that the ledger does not record
/// in place is recorded. A remake reads it as no work of its own, and a second cut is refused,
/// because the start does not stop the zone.
#[cfg(debug_assertions)]
#[test]
fn a_cut_left_by_an_earlier_run_is_finished_by_the_next() {
    for left in ["new", "placed"] {
        let (dir, first) = marked();
        let manager = stopped(&dir);
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let (_, reading) = Journal::open_reading(&zones, &example_test()).unwrap();
        let at = match left {
            "new" => 0,
            _ => 1,
        };
        let cut = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at,
                from: zone::journal::JournalId::new(first),
            }),
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_replacement(
                cut.id.octets(),
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Cut { from: first, at },
                state::FreezeRead::Unread,
            )
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        match left {
            "new" => Journal::write_new(&zones, &cut).unwrap(),
            _ => {
                let mut kept = Journal::create(&zones, &cut).unwrap();
                kept.append(&reading.transactions[0].0).unwrap();
            }
        }
        // The finished cut answers with its own point, whatever point this run asks for.
        assert_eq!(
            manager
                .stopped()
                .decide_cut(&example_test(), Some(0))
                .unwrap(),
            CutDecision::Finished {
                journal: cut.id.octets(),
                at
            },
            "{left}"
        );
        assert!(
            manager
                .control
                .journal(cut.id.octets())
                .unwrap()
                .unwrap()
                .in_place,
            "{left}"
        );
        let new = journal(&dir).with_file_name(format!("{FILE}.new"));
        assert!(journal(&dir).exists() && !new.exists(), "{left}");
        let error = manager
            .stopped()
            .decide_remake(&example_test())
            .expect_err("the cut replays");
        assert!(
            error.to_string().contains("does not stop it"),
            "{left}: {error}"
        );
        let error = manager
            .stopped()
            .decide_cut(&example_test(), None)
            .expect_err("the cut replays");
        assert!(
            error.to_string().contains("does not stop it"),
            "{left}: {error}"
        );
    }
}

/// Cut the journal of `dir` at its default point, which is `point`. The reading of the start
/// then replays the cut journal. A start replays its `point` transactions and stops nothing.
/// An update then goes to the cut journal at the next sequence.
fn cut_starts_and_takes_updates(dir: &tempfile::TempDir, point: u64, case: &str) {
    let CutDecision::Cut(cut) = cut_at(dir, None, "cut-1", 5) else {
        panic!("{case}: a cut is decided");
    };
    assert_eq!(cut.at(), point, "{case}");
    assert!(reading_of(&stopped(dir)).is_ok(), "{case}: the cut replays");
    let (manager, _live, replayed) = restarted(dir);
    assert!(
        replayed.stopped.is_empty(),
        "{case}: {:?}",
        replayed.stopped
    );
    let count = usize::try_from(point).unwrap();
    assert_eq!(replayed.replayed, [(example_test(), count)], "{case}");
    manager
        .zones()
        .submit_update(command("u9", add("z", 9)), UnixSeconds::new(600))
        .unwrap();
    let place = manager.control.places_of(&id("u9")).unwrap()[0];
    let (header, _) = Header::read(&std::fs::read(journal(dir)).unwrap()).unwrap();
    assert_eq!(
        (place.journal, place.sequence),
        (header.id.octets(), point + 1),
        "{case}"
    );
}

/// A crash stops a cut after each step of the order of a new journal. The next run of the
/// command finishes it, with or without a start between, and one audit row stays. The start
/// finishes nothing. It stops the zone after steps 1 to 3, and serves it after step 4. After
/// step 3 the file is missing, and the point 2 is past the floor 0, so the journal is lost. The
/// finished cut keeps frames 1 and 2, and an update then goes to it at sequence 3.
#[cfg(debug_assertions)]
#[test]
fn a_cut_stopped_after_each_step_is_finished_with_one_row() {
    for last in 1..=4 {
        for then in ["again", "start"] {
            let case = format!("after step {last}, {then}");
            let (dir, first) = three("damaged");
            assert!(matches!(
                cut_at(&dir, None, "cut-1", last),
                CutDecision::Cut(_)
            ));
            if then == "start" {
                let (_manager, _live, replayed) = restarted(&dir);
                assert_eq!(replayed.stopped.len(), usize::from(last < 4), "{case}");
            }
            let decided = cut_at(&dir, None, "cut-2", 5);
            if last == 1 {
                assert!(matches!(decided, CutDecision::Cut(_)), "{case}");
            } else {
                assert!(
                    matches!(decided, CutDecision::Finished { at: 2, .. }),
                    "{case}: {decided:?}"
                );
            }
            assert_eq!(cut_rows(&dir), 1, "{case}");
            let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            let replacement = zone::journal::Replacement::Cut {
                at: 2,
                from: zone::journal::JournalId::new(first),
            };
            assert_eq!(reading.header.replacement, Some(replacement), "{case}");
            assert_eq!(reading.transactions.len(), 2, "{case}");
            let cut = reading.header.id.octets();
            let row = stopped(&dir).control.journal(cut).unwrap();
            assert!(row.is_some_and(|row| !row.remake && row.in_place), "{case}");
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
                .submit_update(command("u4", add("d", 4)), UnixSeconds::new(600))
                .unwrap();
            let place = manager.control.places_of(&id("u4")).unwrap()[0];
            assert_eq!((place.journal, place.sequence), (cut, 3), "{case}");
        }
    }
}

/// A cut at the header base keeps no frame. Its header names the point 0 and the journal it
/// cuts, and one audit row records it. A start replays nothing and stops nothing, and an
/// update goes to the cut at sequence 1.
#[cfg(debug_assertions)]
#[test]
fn a_cut_at_the_header_base_keeps_no_frame() {
    let (dir, first) = three("damaged");
    assert!(matches!(
        cut_at(&dir, Some(0), "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let replacement = zone::journal::Replacement::Cut {
        at: 0,
        from: zone::journal::JournalId::new(first),
    };
    assert_eq!(reading.header.replacement, Some(replacement));
    assert!(reading.transactions.is_empty());
    assert_eq!(cut_rows(&dir), 1);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.replayed.is_empty(), "{:?}", replayed.replayed);
    manager
        .zones()
        .submit_update(command("u4", add("d", 4)), UnixSeconds::new(600))
        .unwrap();
    let place = manager.control.places_of(&id("u4")).unwrap()[0];
    assert_eq!(
        (place.journal, place.sequence),
        (reading.header.id.octets(), 1)
    );
}

/// A cut journal starts and takes updates, for a damaged journal and for one that ends short.
#[test]
fn a_cut_journal_starts_and_takes_updates() {
    for case in ["damaged", "short"] {
        let (dir, _) = three(case);
        cut_starts_and_takes_updates(&dir, 2, case);
    }
}

/// A file that changed between the decision and the cut makes nothing. It writes no new
/// journal, no row of the ledger, no audit row and no `.new`. The cut is refused, and must be
/// decided again. The file goes missing or holds another journal. Or it keeps its header and
/// ends short of the point at 2, holds another frame 2, or holds another header base. A
/// directory in place of the file cannot be read, and answers as unreadable.
#[cfg(debug_assertions)]
#[test]
fn a_cut_of_a_file_that_changed_makes_nothing() {
    for case in [
        "missing",
        "another journal",
        "short of the point",
        "another frame",
        "another base",
        "a directory",
    ] {
        let (dir, _) = three("damaged");
        let manager = stopped(&dir);
        let CutDecision::Cut(cut) = manager.stopped().decide_cut(&example_test(), None).unwrap()
        else {
            panic!("{case}: a cut is decided");
        };
        let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        let mut header = reading.header.clone();
        match case {
            "another journal" => header.id = new_id(),
            "another base" => (header.base, header.base_checksum) = (1, [7; 32]),
            _ => {}
        }
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        if case == "a directory" {
            std::fs::create_dir(journal(&dir)).unwrap();
        } else if case != "missing" {
            let mut again = Journal::create(&zones, &header).unwrap();
            let frames = match case {
                "short of the point" | "another frame" => 1,
                _ => 0,
            };
            for (transaction, _) in &reading.transactions[..frames] {
                again.append(transaction).unwrap();
            }
            if case == "another frame" {
                let mut other = reading.transactions[1].0.clone();
                other.time += 1;
                again.append(&other).unwrap();
            }
        }
        let journals = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                .unwrap()
        };
        let before = journals(&manager);
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let command = state::JournalCommand {
            id: &id("cut-1"),
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal cut example-test",
            now: UnixSeconds::new(500),
        };
        let error = manager
            .stopped()
            .make_cut(cut, &command)
            .expect_err("changed");
        // A directory is no regular file, so its place is not read.
        if case == "a directory" {
            assert!(
                matches!(&error, JournalCommandError::Refused(said) if said.contains("is not a regular file")),
                "{case}: {error}"
            );
        } else {
            assert!(
                matches!(error, JournalCommandError::Refused(_)),
                "{case}: {error}"
            );
            let words = "changed since the cut was decided";
            assert!(error.to_string().contains(words), "{case}: {error}");
        }
        assert_eq!(journals(&manager), before, "{case}");
        assert_eq!(cut_rows(&dir), 0, "{case}");
        assert!(
            !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
            "{case}"
        );
    }
}

/// A command waits across a crash of the cut between steps 3 and 4. The file is
/// missing, and the cut is not in place. Past the floor, the point of the cut makes the journal
/// lost, so the recovery keeps the command waiting. The cut again finishes, and the next
/// recovery decides it. At the floor, the cut keeps nothing past the files. So the recovery
/// decides the command at once, as the cut does.
#[test]
fn a_command_waits_across_a_cut_only_where_its_point_is_past_the_floor() {
    for (at, point) in [(None, 2), (Some(0), 0)] {
        let (dir, _) = three("damaged");
        let old = std::fs::read(journal(&dir)).unwrap();
        stopped(&dir)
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
        let CutDecision::Cut(cut) = cut_at(&dir, at, "cut-1", 3) else {
            panic!("at {point}: a cut is decided");
        };
        assert_eq!((cut.at(), cut.waiting()), (point, [id("u0")].as_slice()));
        // The crash after step 3 leaves the file missing, the cut in `.new` with its kept
        // frames, and the old file aside.
        let named = |name: &str| journal(&dir).with_file_name(format!("{FILE}.{name}"));
        assert!(!journal(&dir).exists(), "at {point}");
        let new = zone::journal::read(&std::fs::read(named("new")).unwrap()).unwrap();
        let kept = usize::try_from(point).unwrap();
        assert_eq!(new.transactions.len(), kept, "at {point}");
        assert_eq!(std::fs::read(named("replaced")).unwrap(), old, "at {point}");
        let state =
            |dir: &tempfile::TempDir| stopped(dir).control.get(&id("u0")).unwrap().unwrap().state;
        let first = recovered(&dir);
        let waits = first.waiting.contains(&id("u0"));
        assert_eq!(waits, point > 0, "at {point}: {first:?}");
        assert_eq!(first.discarded.contains(&id("u0")), !waits, "at {point}");
        if waits {
            assert_eq!(state(&dir), CommandState::Received, "at {point}");
        }
        let decided = cut_at(&dir, None, "cut-2", 5);
        assert!(
            matches!(decided, CutDecision::Finished { at, .. } if at == point),
            "at {point}: {decided:?}"
        );
        if waits {
            let next = recovered(&dir);
            assert!(next.discarded.contains(&id("u0")), "at {point}: {next:?}");
        }
        assert_eq!(state(&dir), CommandState::Failed, "at {point}");
    }
}

/// A cut survives a later generation. The generation moves the head mark to the cut journal.
/// The base mark stays the floor, a mark of the journal that the cut replaced. A restart then
/// stops nothing. It serves the kept records, without the record that the cut dropped.
#[test]
fn a_cut_survives_a_later_generation() {
    let (dir, first) = three("damaged");
    assert!(matches!(
        cut_at(&dir, None, "cut-1", 5),
        CutDecision::Cut(_)
    ));
    let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let (manager, _live, _replayed) = restarted(&dir);
    generation(&manager, "after-the-cut", note_at("cut"), 700);
    let (held, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(held, cut, "the file still holds the cut");
    let marks = running_marks(&manager);
    assert_eq!(
        (marks.base.journal, marks.base.sequence, marks.base.checksum),
        (first, 0, [0; 32])
    );
    assert_eq!(
        (marks.head.journal, marks.head.sequence),
        (cut.id.octets(), 2)
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "a") && serves(&live, "b") && !serves(&live, "c"));
}

/// A cut survives a generation that marks past it. The test writes 100 transactions and
/// changes `server.toml`, so the head mark is at 100. It damages the 50th, and cuts at the
/// 49th, the default point. The start then serves the base with 49 transactions, and none
/// of the records of 50 to 100.
#[test]
fn a_cut_survives_a_generation_that_marks_past_it() {
    let (dir, manager, _live) = serving();
    for last in 1..=100u8 {
        let name = format!("u{last}");
        manager
            .zones()
            .submit_update(
                command(&name, add(&format!("h{last}"), last)),
                UnixSeconds::new(200),
            )
            .unwrap();
    }
    // The head mark that the generation must record: transaction 100, with its checksum.
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let head = crate::generation::JournalMark {
        journal: reading.header.id.octets(),
        sequence: 100,
        checksum: reading.transactions[99].1,
    };
    let toml = crate::command::tests::replace("server.toml", "# a change\n");
    generation(&manager, "server", toml, 250);
    assert_eq!(running_marks(&manager).head, head);
    drop(manager);
    // The 50th frame starts after the header and 49 frames. Its last octet is the last octet
    // of the checksum.
    let mut written = Vec::new();
    reading.header.write(&mut written);
    for (transaction, _) in &reading.transactions[..50] {
        transaction.write(&mut written).unwrap();
    }
    bytes[written.len() - 1] ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.gone()), (49, 51));
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(example_test(), 49)]);
    assert!(serves(&live, "h1") && serves(&live, "h49"));
    assert!(!serves(&live, "h50") && !serves(&live, "h51") && !serves(&live, "h100"));
}

/// A crash stops a cut after each step, and a start then stops the zone with a reason.
/// The test reads it for a damaged journal and for one that ends short. After step
/// 1 it is the reason that the decision found. After step 2 it is the damage, or a file of a
/// journal that is not the current one. After step 3 the point past the floor makes the
/// journal lost. After step 4 the start stops nothing.
#[test]
fn a_start_after_each_step_of_a_cut_gives_its_reason() {
    for (case, last, words) in [
        ("damaged", 1, Some("damaged after transaction 2")),
        ("short", 1, Some("does not reach sequence 3")),
        ("damaged", 2, Some("damaged after transaction 2")),
        (
            "short",
            2,
            Some("which is not the current journal of the zone"),
        ),
        ("damaged", 3, Some("does not reach sequence 2")),
        ("short", 3, Some("does not reach sequence 2")),
        ("damaged", 4, None),
        ("short", 4, None),
    ] {
        let (dir, _) = three(case);
        assert!(matches!(
            cut_at(&dir, None, "cut-1", last),
            CutDecision::Cut(_)
        ));
        if last == 4 {
            // Step 5 did not run, so the ledger records the cut out of place.
            let (cut, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
            let row = stopped(&dir).control.journal(cut.id.octets()).unwrap();
            assert!(row.is_some_and(|row| !row.in_place), "{case}");
        }
        let (_manager, _live, replayed) = restarted(&dir);
        let reasons: Vec<&str> = replayed
            .stopped
            .iter()
            .map(|(_, reason)| reason.as_str())
            .collect();
        let Some(words) = words else {
            assert!(reasons.is_empty(), "{case}, step {last}: {reasons:?}");
            continue;
        };
        assert_eq!(reasons.len(), 1, "{case}, step {last}: {reasons:?}");
        assert!(
            reasons[0].contains(words),
            "{case}, step {last}: {reasons:?}"
        );
    }
}

/// A header cut short in a zone that no revision marks or lists is a create that did not
/// finish: the start moves it aside under a name that no earlier file holds, so the octets of
/// every torn create stay, and the next update makes the journal again.
#[test]
fn the_start_moves_a_header_cut_short_aside() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let path = journal(&dir);
    let directory = path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("updates.jnl.torn"), b"earlier").unwrap();
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(!path.exists());
    assert_eq!(
        std::fs::read(directory.join("updates.jnl.torn")).unwrap(),
        b"earlier"
    );
    assert_eq!(
        std::fs::read(directory.join("updates.jnl.torn.2")).unwrap(),
        b"TADORUJ1"
    );
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    assert!(path.exists());
}

/// A remake is refused where a `[[forward]]` needs a cut that only the journal of the zone
/// holds. An update of `other.test` delegates `iot`, and a generation forwards
/// `iot.other.test`. Once the journal is damaged, the start stops the zone and serves the rest.
/// A remake would serve the files of `other.test`, which hold no cut at `iot`.
#[test]
fn a_remake_is_refused_where_a_forward_needs_a_cut_of_its_journal() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let mut delegation = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    delegation.extend_from_slice(b"\x02ns\x07example\x03net\x00");
    manager
        .zones()
        .submit_update(
            command_other("o1", update_in(OTHER, &delegation, b"\x03iot")),
            UnixSeconds::new(200),
        )
        .unwrap();
    let forward = "[[forward]]\nsuffix = \"iot.other.test\"\nto = [\"192.0.2.53\"]\n";
    generation(
        &manager,
        "forward",
        crate::command::tests::replace("server.toml", forward),
        250,
    );
    other_stopped(&dir, manager);
    let (_manager, _live, replayed) = restarted(&dir);
    let stopped_zones: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped_zones, [other_test()]);
    drop(_manager);
    refused_with(
        stopped(&dir).stopped().decide_remake(&other_test()),
        "across the files",
    );
}

/// A cut is checked at its point. The journal of `other.test` deletes the alias `mail`, adds it
/// again, and deletes it again. An MX of `example.test` then names `mail.other.test`, and a
/// fourth frame is damaged. A cut at 2 keeps the alias and drops the frame that mends it, so
/// it is refused. A cut at 3 passes, and the next start replays its three frames and serves
/// the MX.
#[test]
fn a_cut_that_keeps_a_breaking_frame_and_drops_its_mend_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    let delete = update_in(OTHER, &[0, 5, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04mail");
    let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 15];
    alias.extend_from_slice(b"\x02ns\x05other\x04test\x00");
    let alias = update_in(OTHER, &alias, b"\x04mail");
    for (name, change) in [("o1", delete.clone()), ("o2", alias), ("o3", delete)] {
        manager
            .zones()
            .submit_update(command_other(name, change), UnixSeconds::new(200))
            .unwrap();
    }
    let records = format!("{ZONE_RECORDS}mx IN MX 10 mail.other.test.\n");
    let edit = crate::command::tests::replace("zones/example-test/records.zone", &records);
    generation(&manager, "mx", edit, 250);
    let more = update_in(OTHER, &address_record(26), b"\x04more");
    manager
        .zones()
        .submit_update(command_other("o4", more), UnixSeconds::new(260))
        .unwrap();
    drop(manager);
    damage_other(&dir);
    drop(restarted(&dir));
    refused_with(
        stopped(&dir).stopped().decide_cut(&other_test(), Some(2)),
        "is an alias",
    );
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&other_test(), Some(3))
        .unwrap()
    else {
        panic!("a cut at 3 to make");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut other-test",
        now: UnixSeconds::new(500),
    };
    manager.stopped().make_cut(cut, &journal_command).unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(other_test(), 3)]);
    assert!(serves(&live, "mx"));
}

/// A retry of a cut that a crash stopped after step 2 finishes first, though the files break
/// a rule that the journal mends. The check of the set after a command runs only for new work.
#[test]
fn a_retry_of_an_interrupted_cut_finishes_where_the_files_break_a_rule() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    drop(restarted(&dir));
    let manager = stopped(&dir);
    let CutDecision::Cut(cut) = manager.stopped().decide_cut(&other_test(), None).unwrap() else {
        panic!("a cut to decide");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let journal_command = state::JournalCommand {
        id: &id("cut-1"),
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut other-test",
        now: UnixSeconds::new(500),
    };
    manager.make_cut_through(&cut, &journal_command, 2).unwrap();
    drop(manager);
    let decided = stopped(&dir)
        .stopped()
        .decide_cut(&other_test(), None)
        .unwrap();
    assert!(
        matches!(decided, CutDecision::Finished { .. }),
        "{decided:?}"
    );
}

/// A forward at a cut that an update added passes, because the check of the generation reads
/// the zone with its journal replayed. A check of the files alone refuses it, as an earlier
/// build did. The next start serves the forward and the cut.
#[test]
fn a_forward_at_a_cut_that_an_update_added_passes() {
    let (dir, manager, _live) = serving();
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    let forward = crate::command::tests::replace("server.toml", FORWARD);
    let error = manager
        .submit(
            crate::command::tests::command("files", forward),
            UnixSeconds::new(150),
        )
        .expect_err("the files hold no cut at iot");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    forward_at_added_cut(&manager);
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    let snapshot = live.snapshot();
    assert_eq!(snapshot.server.forwards().iter().count(), 1);
    let iot = dns_proto::Name::from_text("iot.example.test").unwrap();
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.stopped().is_none() && zone.cut_at_or_above(&iot).is_some());
}

/// A generation that adds a stub zone at `iot.<apex>`, whose server is inside it.
fn stub_at_iot(apex: &str) -> Payload {
    let file = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/iot-stub/{name}")),
        content,
    };
    Payload::Batch(vec![
        file(
            "zone.toml",
            format!("name = \"iot.{apex}\"\nkind = \"stub\"\n"),
        ),
        file(
            "records.zone",
            format!("iot.{apex}. 300 IN NS ns.iot.{apex}.\nns.iot.{apex}. 300 IN A 192.0.2.53\n"),
        ),
    ])
}

/// A stub at a cut that an update added passes, as a forward there does: the check of the
/// generation reads the zones with their journals replayed, and a check of the files alone
/// refuses it. The checkpoint of the zone then lands, and the next start serves the stub and
/// the cut.
#[test]
fn a_stub_at_a_cut_that_an_update_added_passes() {
    let (dir, manager, _live) = serving();
    FILES_ALONE.with(|files_alone| files_alone.set(true));
    let error = manager
        .submit(
            crate::command::tests::command("files", stub_at_iot("example.test")),
            UnixSeconds::new(150),
        )
        .expect_err("the files hold no cut at iot");
    assert!(error.to_string().contains("inside the zone"), "{error}");
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .zones()
        .submit_update(
            command("cut", update(&cut, b"\x03iot")),
            UnixSeconds::new(200),
        )
        .unwrap();
    generation(&manager, "stub", stub_at_iot("example.test"), 260);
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
                UnixSeconds::new(300)
            )
            .unwrap(),
        crate::Checkpointed::Made(_)
    ));
    drop(manager);
    let (_manager, live, _replayed) = restarted(&dir);
    let snapshot = live.snapshot();
    let iot = dns_proto::Name::from_text("www.iot.example.test").unwrap();
    assert!(
        snapshot.stubs.covering(&iot).is_some(),
        "the stub is served"
    );
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.cut_at_or_above(&iot).is_some(), "the cut is served");
}

/// An update that deletes the cut over a stub inside the zone is refused, because the zone
/// would then answer the names of the stub itself. The cut and the stub stay.
#[test]
fn an_update_that_removes_the_cut_over_a_stub_is_refused() {
    let (_dir, manager, live) = serving();
    add_cut_zone(&manager, "third", 121);
    generation(&manager, "stub", stub_at_iot("third.test"), 130);
    let command = Command {
        id: id("cut-third"),
        origin: ChangeOrigin::DynamicUpdate {
            zone: String::from("third-test"),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("third-test").unwrap(),
            update: update_in(
                b"\x05third\x04test\x00",
                &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0],
                b"\x03iot",
            ),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
    };
    let refused = manager
        .zones()
        .submit_update(command, UnixSeconds::new(230))
        .expect_err("the cut over a stub");
    let said = format!("{refused:?}");
    assert!(said.contains("inside the zone third-test"), "{said}");
    let iot = dns_proto::Name::from_text("www.iot.third.test").unwrap();
    let snapshot = live.snapshot();
    assert!(snapshot.stubs.covering(&iot).is_some());
    let zone = snapshot.zones.covering(&iot).unwrap();
    assert!(zone.cut_at_or_above(&iot).is_some(), "the cut stays");
}

/// The journal of a listed zone is read and never cut: a torn tail stays, and the zone serves
/// its files. A listed journal of another zone stops the zone.
#[cfg(debug_assertions)]
#[test]
fn a_listed_journal_is_not_cut_and_must_be_its_own() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let path = journal(&dir);
    let mut torn = std::fs::read(&path).unwrap();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(replayed.at_files[0].1.contains("unmarked"));
    assert!(replayed.cut.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), torn, "nothing is cut");
    drop(manager);

    let elsewhere = tempfile::tempdir().unwrap();
    let header = Header {
        zone: other_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(elsewhere.path(), &header).unwrap();
    let other = elsewhere.path().join("other-test").join(FILE);
    std::fs::copy(&other, &path).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.at_files);
    assert!(
        replayed.stopped[0].1.contains("another zone"),
        "{}",
        replayed.stopped[0].1
    );
}

/// A header cut short is moved aside only where the revision neither marks nor lists the
/// journal. A marked journal cut short stays, and its zone is stopped. A generation made before
/// the replay, as the reconcile makes one, does not list it either.
#[test]
fn a_header_cut_short_is_moved_aside_only_where_nothing_marks_it() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    let path = journal(&dir);
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(path.exists(), "a marked journal stays");
    assert_eq!(replayed.stopped.len(), 1);

    let (dir, manager, _live) = serving();
    drop(manager);
    let path = journal(&dir);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let (manager, _live, replayed) =
        restarted_with(&dir, |manager| generation(manager, "note", note(), 250));
    assert_eq!(replayed.cut, [example_test()], "{:?}", replayed.stopped);
    assert!(!path.exists());
    assert!(path.with_extension("jnl.torn").exists(), "moved aside");
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
}

/// A short last frame that nothing knows past is a torn append: the start cuts it, replays the
/// whole transactions, and the zone takes the next update.
#[test]
fn the_start_cuts_a_torn_append() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let path = journal(&dir);
    let whole = std::fs::read(&path).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&[0, 0, 1]);
    std::fs::write(&path, &torn).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.cut, [example_test()]);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        whole,
        "cut back to the whole frames"
    );
    assert!(serves(&live, "a"));
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .unwrap();
}

/// A journal cut back below the head of the marks of the live revision, where the ledger holds
/// no place of the transaction cut and this process wrote none, is lost: only the marks know.
#[cfg(debug_assertions)]
#[test]
fn a_journal_cut_below_the_head_of_its_marks_is_refused() {
    // A journal whose places the ledger never got: the outcome of its update was not written, a
    // generation marked the journal, and the journal was cut before a start could recover the
    // place. It is copied from another server here only to get such a journal, so the revision
    // it was made under is recorded by hand.
    let (elsewhere, other, _other_live) = serving();
    other
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let bytes = std::fs::read(journal(&elsewhere)).unwrap();
    let (dir, manager, _live) = serving();
    std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (header, _) = Header::read(&bytes).unwrap();
    let served = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], served)
        .unwrap();
    manager.control.record_in_place(header.id.octets()).unwrap();
    generation(&manager, "note", note(), 250);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(
        (
            record.journals[0].base.sequence,
            record.journals[0].head.sequence
        ),
        (0, 1)
    );
    let (_, length) = Header::read(&bytes).unwrap();
    std::fs::write(journal(&dir), &bytes[..length]).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("the marks name transaction 1");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(transactions(&dir).is_empty());
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// The digest of the head covers the whole header: a header rewritten with a cut it did not
/// have, every frame kept, is another journal.
#[cfg(debug_assertions)]
#[test]
fn a_header_rewritten_with_a_cut_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    header.replacement = Some(zone::journal::Replacement::Cut {
        at: 0,
        from: zone::journal::JournalId::new([6; 16]),
    });
    let mut rewritten = Vec::new();
    header.write(&mut rewritten);
    rewritten.extend_from_slice(&bytes[length..]);
    std::fs::write(journal(&dir), &rewritten).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("another header");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 1);
}

/// A journal with the head's id, cut to a header whose base is the head's place and whose base
/// checksum is the frame's, is not the journal this process wrote: the digest of its history
/// differs. The ledger keeps base 0 for the journal, so the file does not hold its floor, and
/// the generation keeps the anchor.
#[cfg(debug_assertions)]
#[test]
fn a_journal_cut_to_the_place_of_the_head_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        let mut header = reading.header.clone();
        header.base = 1;
        header.base_checksum = reading.transactions[0].1;
        let mut cut = Vec::new();
        header.write(&mut cut);
        std::fs::write(journal(&dir), &cut).unwrap();
        note_of(&manager, files_alone);
        let running = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(running).unwrap().unwrap();
        assert_eq!(
            (
                record.journals[0].base.sequence,
                record.journals[0].head.sequence
            ),
            (0, 0),
            "marked at its anchor"
        );
        let error = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
            .expect_err("another history");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "does not hold the marks"),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
        let row = manager.control.get(&id("u2")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }
}

/// In a zone with no anchor, the point of the cut that made the journal in the file is a pair
/// that counts for it. Cut at 7 with the file ending at 3, the journal lost kept
/// frames, so the update waits, whether or not the ledger knows sequence 5 of the journal cut.
/// Cut at 3, nothing that counts is past the end, so the update is decided. A cut recorded out
/// of the journal in the file does not count for a zone with no anchor, so it leaves the update
/// decided too.
#[cfg(debug_assertions)]
#[test]
fn a_pair_through_a_cut_keeps_an_update_of_a_zone_with_no_anchor() {
    let cases = [
        (7, true, false, true),
        (7, false, false, true),
        (3, true, false, false),
        (3, true, true, false),
    ];
    for (at, known, cut_out, waits) in cases {
        let (dir, manager) = crate::command::tests::manager();
        let first = new_id().octets();
        let second = new_id();
        // A revision that does not run, so the zone has no anchor.
        manager
            .control
            .record_journal(first, "example-test", 0, [0; 32], Revision::new(99))
            .unwrap();
        manager.control.record_in_place(first).unwrap();
        if known {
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
                        journal: first,
                        sequence: 5,
                    }],
                )
                .unwrap();
        }
        manager
            .control
            .record_replacement(
                second.octets(),
                "example-test",
                0,
                [0; 32],
                Revision::new(99),
                state::Replacement::Cut { from: first, at },
                state::FreezeRead::Unread,
            )
            .unwrap();
        manager.control.record_in_place(second.octets()).unwrap();
        if cut_out {
            let third = new_id().octets();
            manager
                .control
                .record_replacement(
                    third,
                    "example-test",
                    0,
                    [0; 32],
                    Revision::new(99),
                    state::Replacement::Cut {
                        from: second.octets(),
                        at: 1,
                    },
                    state::FreezeRead::Unread,
                )
                .unwrap();
            manager.control.record_in_place(third).unwrap();
        }
        let header = Header {
            zone: example_test(),
            id: second,
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at,
                from: zone::journal::JournalId::new(first),
            }),
        };
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let mut journal = Journal::create(&zones, &header).unwrap();
        for sequence in 1..=3 {
            journal
                .append(&Transaction {
                    kind: Kind::Change,
                    sequence,
                    serial_before: Serial::new(1),
                    serial_after: Serial::new(2),
                    time: 1,
                    command: command_digest(&id(&format!("old{sequence}"))),
                    removed: Vec::new(),
                    added: Vec::new(),
                    noted: Vec::new(),
                })
                .unwrap();
        }
        drop(journal);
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
        if waits {
            assert_eq!(
                recovered.waiting,
                [id("u1")],
                "cut at {at}, {known}, {cut_out}"
            );
        } else {
            let waiting = &recovered.waiting;
            assert!(
                waiting.is_empty(),
                "cut at {at}, {known}, {cut_out}: {waiting:?}"
            );
            assert_eq!(
                recovered.discarded,
                [id("u1")],
                "cut at {at}, {known}, {cut_out}"
            );
        }
    }
}

/// A journal cut under a new id (`tadoru zone journal cut`), holding its header alone, is read
/// whole: the marks of the old id say nothing of it, and a command that no journal holds is
/// discarded. A journal replaced by another without a cut reads the same today.
#[cfg(debug_assertions)]
#[test]
fn a_journal_cut_under_a_new_id_is_read() {
    let (dir, manager, _live) = serving();
    let old = journal_naming(&dir, "someone-else");
    generation(&manager, "note", note(), 150);
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: Some(zone::journal::Replacement::Cut {
            at: 0,
            from: zone::journal::JournalId::new(old.journal),
        }),
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    std::fs::write(journal(&dir), &bytes).unwrap();
    manager
        .control
        .record_without_revision(
            &id("u1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(160),
        )
        .unwrap();
    let recovered = manager.recover(UnixSeconds::new(200)).unwrap();
    assert_eq!(recovered.discarded, [id("u1")]);
    assert!(recovered.waiting.is_empty());
}

/// The same crash, with a damaged tail after it: the start stops the zone and leaves the
/// ledger below the file, and a cut takes the base of the file and raises the ledger to it.
/// Review found a cut that refused any base but the ledger's.
#[test]
fn a_cut_takes_the_base_of_a_file_that_a_prune_raised() {
    let (dir, journal) = pruned_before_the_ledger();
    let mut bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(super::tests::journal(&dir), bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    assert_eq!(manager.control.journal(journal).unwrap().unwrap().base, 0);
    drop(manager);
    let CutDecision::Cut(cut) = cut_at(&dir, None, "cut-1", 5) else {
        panic!("a cut of the damaged tail");
    };
    assert_eq!((cut.at(), cut.base()), (4, 3));
    let stopped = stopped(&dir);
    assert_eq!(stopped.control.journal(journal).unwrap().unwrap().base, 3);
    drop(stopped);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "d"));
}
