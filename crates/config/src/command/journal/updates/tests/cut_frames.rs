//! The cut of a journal whose kept frames the writer of today would not write: a point past the
//! highest sequence that the ledger records (a cut that keeps a frame past `MAX_FRAME`).
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// The journal of `three("whole")`, written again with its id and its three transactions after a
/// header base of `base` with the checksum `[9; 32]`, the last frame damaged. The running record
/// marks the zone at the base and at the first frame, so the files, which hold no update, are the
/// zone at the base, and the frames past it replay onto them. Gives the directory, the id of the
/// journal, and the checksums of its frames as they were written.
#[cfg(debug_assertions)]
fn rebased(base: u64) -> (tempfile::TempDir, [u8; 16], Vec<[u8; 32]>) {
    let (dir, first) = three("whole");
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let header = Header {
        base,
        base_checksum: [9; 32],
        ..reading.header.clone()
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let mut sums = Vec::new();
    for (step, (transaction, _)) in (1..).zip(&reading.transactions) {
        let mut moved = transaction.clone();
        moved.sequence = base + step;
        sums.push(moved.write(&mut bytes).unwrap());
    }
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(journal(&dir), &bytes).unwrap();
    set_marks(&stopped(&dir), first, (base, [9; 32]), (base + 1, sums[0]));
    (dir, first, sums)
}

/// The ledger records no sequence past `i64::MAX`, so the cut refuses a point past it before it
/// says or makes anything. The journal holds whole frames at `i64::MAX` and one past it, and its
/// last good frame is the one past it. The refusal names `--at`. The control: a cut at `i64::MAX`
/// is decided and made, keeps one frame, and starts.
#[cfg(debug_assertions)]
#[test]
fn a_cut_past_the_highest_sequence_of_the_ledger_is_refused() {
    let base = u64::try_from(i64::MAX).unwrap() - 1;
    let (dir, first, _) = rebased(base);
    let error = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), None)
        .expect_err("past the ledger");
    assert!(matches!(error, JournalCommandError::Refused(_)), "{error}");
    let words = format!(
        "the point {} of zone example-test is past {}, the highest sequence that the ledger \
         records. A point at or below it, given with `--at`, keeps the frames up to it",
        base + 2,
        i64::MAX
    );
    assert!(error.to_string().contains(&words), "{error}");
    assert_eq!(cut_rows(&dir), 0);
    let CutDecision::Cut(cut) = cut_at(&dir, Some(base + 1), "cut-1", 5) else {
        panic!("a cut is decided");
    };
    assert_eq!((cut.at(), cut.base(), cut.from()), (base + 1, base, first));
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let replacement = zone::journal::Replacement::Cut {
        at: base + 1,
        from: zone::journal::JournalId::new(first),
    };
    assert_eq!(reading.header.replacement, Some(replacement));
    let kept: Vec<u64> = reading
        .transactions
        .iter()
        .map(|(t, _)| t.sequence)
        .collect();
    assert_eq!(kept, [base + 1]);
    assert_eq!(cut_rows(&dir), 1);
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.replayed, [(example_test(), 1)]);
}

/// The update that adds a TXT record of three strings of 200 octets at `<label>.example.test`, so
/// its frame is about five times as long as the frame of [`add`].
#[cfg(debug_assertions)]
fn add_text(label: &str) -> Update<'static> {
    let mut owner = vec![u8::try_from(label.len()).unwrap()];
    owner.extend_from_slice(label.as_bytes());
    let mut text = Vec::new();
    for _ in 0..3 {
        text.push(200);
        text.extend_from_slice(&[b't'; 200]);
    }
    let mut rest = vec![0, 16, 0, 1, 0, 0, 1, 0x2c];
    rest.extend_from_slice(&u16::try_from(text.len()).unwrap().to_be_bytes());
    rest.extend_from_slice(&text);
    update(&rest, &owner)
}

/// A cut keeps a frame past the bound of the writer as the file holds it, wherever the frame sits
/// against the floor of the running revision: below it, at it, or past it. Three updates make
/// frames 1 to 3, one of them large, and frame 3 is damaged, so the cut is at 2. The files hold the
/// updates up to the floor, and the running record marks the zone at the floor and at 3. The writer
/// is held to one octet less than the large frame. The control: the writer refuses that frame, and
/// takes the small one. The cut is then made, and its file holds the header of the cut and the
/// octets of frames 1 and 2 as the old file holds them. A start serves the zone, replays the kept
/// frames past the floor, and an update lands at 3.
#[cfg(debug_assertions)]
#[test]
fn a_cut_keeps_a_frame_past_the_bound_of_the_writer() {
    for (case, large, floor) in [
        ("below the floor", 1, 2),
        ("at the floor", 1, 1),
        ("past the floor", 2, 0),
    ] {
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, live) = serving();
        let mut exports = Vec::new();
        for (step, (name, label)) in (1..).zip([("u1", "a"), ("u2", "b"), ("u3", "c")]) {
            let update = match step == large {
                true => add_text(label),
                false => add(label, step),
            };
            manager
                .zones()
                .submit_update(command(name, update), UnixSeconds::new(200))
                .unwrap();
            let served = live.load();
            let zone = served
                .zones
                .iter()
                .find(|zone| zone.id() == &example_test());
            exports.push(zone.unwrap().export());
        }
        match floor {
            0 => generation(&manager, "note", note(), 250),
            _ => {
                let records = crate::command::tests::replace(
                    "zones/example-test/records.zone",
                    &exports[floor - 1],
                );
                generation(&manager, "records", records, 250);
            }
        }
        let first = manager.control.places_of(&id("u1")).unwrap()[0].journal;
        drop(manager);
        let old = std::fs::read(journal(&dir)).unwrap();
        let reading = zone::journal::read(&old).unwrap();
        let checksum = |sequence: usize| reading.transactions[sequence - 1].1;
        let length = |sequence: usize| {
            let mut out = Vec::new();
            reading.transactions[sequence - 1]
                .0
                .write(&mut out)
                .unwrap();
            out.len()
        };
        let mut damaged = old.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(journal(&dir), &damaged).unwrap();
        if floor > 0 {
            let at = u64::try_from(floor).unwrap();
            set_marks(
                &stopped(&dir),
                first,
                (at, checksum(floor)),
                (3, checksum(3)),
            );
        }
        let large = usize::from(large);
        let small = 3 - large;
        let bound = length(large) - 1;
        assert!(length(small) <= bound, "{case}");
        let (refused, taken, decided) = zone::journal::with_writer_bound(bound, || {
            let write = |sequence: usize| {
                reading.transactions[sequence - 1]
                    .0
                    .write(&mut Vec::new())
                    .map(|_| ())
            };
            (write(large), write(small), cut_at(&dir, None, "cut-1", 5))
        });
        assert!(
            matches!(refused, Err(zone::journal::JournalError::TooLong { .. })),
            "{case}: {refused:?}"
        );
        assert_eq!(taken, Ok(()), "{case}");
        let CutDecision::Cut(cut) = decided else {
            panic!("{case}: a cut is decided");
        };
        assert_eq!((cut.at(), cut.base(), cut.from()), (2, 0, first), "{case}");
        let new = std::fs::read(journal(&dir)).unwrap();
        let (header, start) = Header::read(&new).unwrap();
        let replacement = zone::journal::Replacement::Cut {
            at: 2,
            from: zone::journal::JournalId::new(first),
        };
        assert_eq!(
            (header.base, header.replacement),
            (0, Some(replacement)),
            "{case}"
        );
        let end = start + length(1) + length(2);
        assert_eq!(&new[start..], &old[start..end], "{case}");
        assert!(
            !journal(&dir).with_file_name(format!("{FILE}.new")).exists(),
            "{case}"
        );
        assert_eq!(cut_rows(&dir), 1, "{case}");
        let (manager, _live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{case}: {:?}",
            replayed.stopped
        );
        let past = 2 - floor;
        let expected: Vec<(zone::ZoneId, usize)> = match past {
            0 => Vec::new(),
            _ => vec![(example_test(), past)],
        };
        assert_eq!(replayed.replayed, expected, "{case}");
        manager
            .zones()
            .submit_update(command("u4", add("d", 4)), UnixSeconds::new(600))
            .unwrap();
        let place = manager.control.places_of(&id("u4")).unwrap()[0];
        assert_eq!(
            (place.journal, place.sequence),
            (header.id.octets(), 3),
            "{case}"
        );
    }
}

/// A writer reads the header alone of an `updates.jnl.new` that no row names, before it moves it
/// aside. A copy that a crash cut short can be as long as the journal it copies, and this one is a
/// sparse file of 1 TiB with the header of a journal that the ledger does not know. It goes to
/// `updates.jnl.replaced` whole, and `updates.jnl` stays. A read of it whole would ask for 1 TiB of
/// memory first.
#[test]
fn a_new_journal_that_no_row_names_goes_aside_unread() {
    let (dir, _first) = marked();
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    std::fs::write(&new, &bytes).unwrap();
    const TIB: u64 = 1 << 40;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&new)
        .unwrap()
        .set_len(TIB)
        .unwrap();
    let before = std::fs::read(journal(&dir)).unwrap();
    let manager = stopped(&dir);
    let revision = manager.generations.current().unwrap().unwrap();
    assert_eq!(
        manager
            .finish_journal(&example_test(), revision.value())
            .map_err(|error| error.to_string()),
        Ok(None)
    );
    assert!(!new.exists());
    let aside = journal(&dir).with_file_name(format!("{FILE}.replaced"));
    assert_eq!(std::fs::metadata(&aside).unwrap().len(), TIB);
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), before);
}

/// A copy of a cut that a crash cut short inside its last frame, before its one sync and before
/// the ledger names it, goes aside at the next run, which decides the cut again and makes it with
/// one audit row. The torn copy is in `updates.jnl.replaced`, the old journal in
/// `updates.jnl.replaced.2`, and a start serves the cut.
#[cfg(debug_assertions)]
#[test]
fn a_copy_cut_short_by_a_crash_goes_aside_and_the_cut_is_made_again() {
    let (dir, first) = three("damaged");
    let old = std::fs::read(journal(&dir)).unwrap();
    assert!(matches!(
        cut_at(&dir, None, "cut-1", 1),
        CutDecision::Cut(_)
    ));
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    let mut torn = std::fs::read(&new).unwrap();
    torn.truncate(torn.len() - 10);
    std::fs::write(&new, &torn).unwrap();
    let decided = cut_at(&dir, None, "cut-2", 5);
    assert!(
        matches!(&decided, CutDecision::Cut(cut) if cut.at() == 2),
        "{decided:?}"
    );
    assert_eq!(cut_rows(&dir), 1);
    let aside = |name: &str| std::fs::read(journal(&dir).with_file_name(name)).unwrap();
    assert_eq!(aside("updates.jnl.replaced"), torn);
    assert_eq!(aside("updates.jnl.replaced.2"), old);
    let reading = zone::journal::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    let replacement = zone::journal::Replacement::Cut {
        at: 2,
        from: zone::journal::JournalId::new(first),
    };
    assert_eq!(reading.header.replacement, Some(replacement));
    assert_eq!(reading.transactions.len(), 2);
    assert_eq!(reading.end, zone::journal::End::Whole);
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
}
