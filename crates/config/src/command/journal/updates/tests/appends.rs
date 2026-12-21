//! The append of an update to its journal, and frames and headers that do not match it.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A journal replaced by another one, with no transaction to compare, is refused: by the head
/// this process wrote where no generation marks the journal yet, and after a restart by the
/// marks of the running generation.
#[cfg(debug_assertions)]
#[test]
fn a_replaced_journal_is_refused() {
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        if marked {
            generation(&manager, "note", note(), 250);
            manager.heads.lock().unwrap().clear();
        }
        let other = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        other.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
            .expect_err("another journal");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{marked}: {error}");
        assert!(transactions(&dir).is_empty(), "{marked}");
    }
}

/// A write to the disk that fails leaves the row at `received` for the recovery by the command
/// id, and the zone takes no further update in this process. The next row says why. The switch
/// fails the write before it starts, so what this holds is the stop, not a frame left whole.
#[cfg(debug_assertions)]
#[test]
fn a_zone_whose_append_did_not_settle_takes_no_update() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u0", add("z", 9)), UnixSeconds::new(150))
        .unwrap();
    zone_store::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("the write fails");
    assert!(matches!(error, UpdateFailed::Unsettled { .. }), "{error}");
    assert_eq!(error.rcode(), Rcode::SERVFAIL);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received, "left for the recovery");
    let next = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .expect_err("unsettled");
    assert!(matches!(next, UpdateFailed::Failed { .. }), "{next}");
    assert_eq!(transactions(&dir).len(), 1, "nothing more was appended");
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// A journal that the applier did not make keeps no first revision: an append to it records
/// none, so the next generation lists its zone rather than marks it.
#[cfg(debug_assertions)]
#[test]
fn an_append_to_a_journal_of_unknown_origin_records_no_first_revision() {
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
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let (on_disk, _) = Header::read(&std::fs::read(journal(&dir)).unwrap()).unwrap();
    assert_eq!(
        on_disk.id, header.id,
        "the update appended to the journal there"
    );
    assert_eq!(
        manager.control.first_revision(header.id.octets()).unwrap(),
        None
    );
    generation(&manager, "note", note(), 300);
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert!(record.journals.is_empty(), "{:?}", record.journals);
    assert_eq!(record.unmarked, ["example-test"]);
}

/// A journal whose last frame is replaced by another valid frame at the same sequence is
/// another journal: the checksum of the head differs, and the update is refused as lost.
#[cfg(debug_assertions)]
#[test]
fn a_frame_replaced_at_the_same_sequence_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut replaced = bytes[..length].to_vec();
    let mut other = reading.transactions[0].0.clone();
    other.time += 1;
    other.write(&mut replaced).unwrap();
    std::fs::write(journal(&dir), &replaced).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("another frame at sequence 1");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert_eq!(transactions(&dir).len(), 1);
}

/// A header with the id and the base that the marks name, but another base checksum, is
/// another journal.
#[cfg(debug_assertions)]
#[test]
fn a_header_with_another_base_checksum_is_refused() {
    let (dir, manager, _live) = serving();
    let header = |checksum: [u8; 32]| Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: zone::journal::JournalId::new([4; 16]),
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
    let mut bytes = Vec::new();
    header([2; 32]).write(&mut bytes);
    std::fs::write(journal(&dir), &bytes).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("another base checksum");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(transactions(&dir).is_empty());
}

/// A valid frame replaced before the last one, with the last one kept, changes the digest of
/// the whole journal, so the next update is refused as lost.
#[cfg(debug_assertions)]
#[test]
fn an_earlier_frame_replaced_is_refused() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let (_, length) = Header::read(&bytes).unwrap();
    let mut replaced = bytes[..length].to_vec();
    let mut first = reading.transactions[0].0.clone();
    first.time += 1;
    first.write(&mut replaced).unwrap();
    let kept = reading.transactions[1].1;
    let rewritten = reading.transactions[1].0.write(&mut replaced).unwrap();
    assert_eq!(rewritten, kept, "the last frame is the same");
    std::fs::write(journal(&dir), &replaced).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(300))
        .expect_err("frame 1 is another frame");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert_eq!(transactions(&dir).len(), 2);
}

/// A generation whose commit hook panics leaves the snapshot before it served, so the heads of
/// its zones stay: a journal of a zone still served, missing afterwards, is lost.
#[test]
fn a_generation_whose_commit_panics_keeps_the_heads() {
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
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let delete = |name: &str| Payload::DeleteFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
    };
    armed.store(true, Ordering::SeqCst);
    let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.submit(
            crate::command::tests::command(
                "delete-zone",
                Payload::Batch(vec![delete("zone.toml"), delete("records.zone")]),
            ),
            UnixSeconds::new(250),
        )
    }));
    assert!(deleted.is_err(), "the commit hook panicked");
    assert_eq!(live.revision(), 1, "the snapshot before is still served");
    std::fs::remove_file(journal(&dir)).unwrap();
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("the zone served lacks its journal");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("lost")),
        "{error}"
    );
    assert!(!journal(&dir).exists(), "no journal was made");
}

/// An append whose write fails and one whose sync fails each say which failed, and each
/// leaves the zone unsettled with SERVFAIL, as before.
#[cfg(debug_assertions)]
#[test]
fn an_append_names_its_write_or_its_sync() {
    for (hook, words) in [
        (
            &zone_store::journal::FAIL_NEXT_APPEND,
            "could not write a transaction",
        ),
        (
            &zone_store::journal::FAIL_NEXT_SYNC,
            "could not sync a transaction",
        ),
    ] {
        let (_dir, manager, _live) = serving();
        hook.with(|fail| fail.set(true));
        let error = manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .expect_err("the append fails");
        assert!(
            matches!(&error, UpdateFailed::Unsettled { reason } if reason.contains(words)),
            "{words}: {error}"
        );
        assert_eq!(error.rcode(), Rcode::SERVFAIL);
    }
}

/// An append at a place that is not the next of its journal is refused, and writes nothing.
/// A write and a sync that fail name their stage by its type.
#[cfg(debug_assertions)]
#[test]
fn an_append_names_its_place_and_its_stage() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let revision = live.snapshot().revision;
    let open = || match manager.bound_reading(
        &example_test(),
        revision.value(),
        &std::cell::Cell::new(false),
    ) {
        Ok(Bound::Journal(open)) => open,
        Ok(Bound::None) => panic!("no journal"),
        Err(error) => panic!("{error}"),
    };
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let change = zone::Change::default();
    let mut journal_of = open();
    let at = journal_of.place();
    let next = JournalPlace {
        sequence: at.sequence + 1,
        ..at
    };
    for wrong in [
        JournalPlace {
            sequence: at.sequence + 2,
            ..at
        },
        at,
        JournalPlace {
            journal: [0x44; 16],
            ..next
        },
    ] {
        assert!(matches!(
            journal_of.append_change_at(
                wrong,
                [0; 16],
                (Serial::new(1), Serial::new(2)),
                100,
                &change
            ),
            Err(Append::Refused(_))
        ));
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }
    for (hook, stage) in [
        (&zone_store::journal::FAIL_NEXT_APPEND, AppendStage::Write),
        (&zone_store::journal::FAIL_NEXT_SYNC, AppendStage::Sync),
    ] {
        let mut journal_of = open();
        hook.with(|fail| fail.set(true));
        assert!(matches!(
            journal_of.append_change_at(
                next,
                [0; 16],
                (Serial::new(1), Serial::new(2)),
                100,
                &change
            ),
            Err(Append::Io { stage: failed, .. }) if failed == stage
        ));
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
    }
}
