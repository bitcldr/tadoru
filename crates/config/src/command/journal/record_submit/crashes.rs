//! Each crash point of a change of records that lands, after a restart. A crash is a landing that a
//! test ends right after one step ([`settle::CRASH_AFTER`]), or a whole state that the test then
//! damages, and a manager dropped and opened again, whose one start recovers and replays. Every
//! assertion after the restart reads that one start, and the disk. The start settles a pending row
//! with no frame of it at its place, and the replay of the start a row with its frame, whole or
//! torn, once it cuts the torn frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use tadoru_core::CommandState;

use super::LandStep;
use super::tests::submission;
use super::{ConfigManager, PANICKED, RecordChangeAnswer, RecordChangeOutcome};
use crate::command::journal::hooks::submit::{
    BEFORE_START, CRASH_AFTER, FAULT, Fault, PANIC_AFTER,
};
use crate::command::journal::record_change::RecordSubmission;
use crate::command::journal::updates::tests::{
    add, add_room_zone, command as update, journal, other_command, restarted_recovered, serving,
};
use crate::command::journal::updates::{Head, ZoneState};
use settings::live::Live;

fn id() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

fn answer(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> RecordChangeAnswer {
    match manager
        .zones()
        .submit_record_change(sent, &|| UnixSeconds::new(now), &|| true, &|| {
            UnixSeconds::new(now)
        }) {
        RecordChangeOutcome::Answered(answer) => answer,
        RecordChangeOutcome::Abandoned => panic!("abandoned"),
    }
}

fn serves(live: &Live, owner: &str) -> bool {
    let name = dns_proto::Name::from_text(owner).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The row of `sent`, as the ledger holds it.
fn row_of(manager: &ConfigManager, sent: &RecordSubmission) -> Option<state::RecordChange> {
    manager
        .control
        .stored_record_change(&sent.key(), UnixSeconds::new(300))
        .unwrap()
}

/// The state of zone example-test in the health report, and its reason.
fn health(manager: &ConfigManager, live: &Live) -> Option<(ZoneState, String)> {
    manager
        .zones()
        .zone_states(&live.snapshot())
        .into_iter()
        .find(|(zone, _, _)| zone == &id())
        .map(|(_, state, reason)| (state, reason.to_string()))
}

/// The id of the journal of example-test on the disk, and its frames by sequence.
fn on_disk(dir: &tempfile::TempDir) -> ([u8; 16], Vec<u64>) {
    let bytes = std::fs::read(journal(dir)).unwrap();
    let reading = zone::journal::read(&bytes).unwrap();
    let frames = reading
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.sequence)
        .collect();
    (reading.header.id.octets(), frames)
}

/// A zone that serves its journal after one update, and another zone, so a test sees that a held
/// zone holds itself alone.
fn served() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    (dir, manager, live)
}

/// After one restart, the pending row of `sent`, whose whole frame is at `sequence` of the journal,
/// settles `applied` after the replay of that start: the zone serves the change, its head is `At`
/// the place, the row names the place and the version that the view of the start names, its command
/// is `activated` at that place, a repeat of the key gets the stored `200` with that version as its
/// ETag, and the zone takes the next update.
fn applied_after_restart(dir: &tempfile::TempDir, sent: &RecordSubmission, sequence: u64) {
    let (manager, live, replayed, recovered) = restarted_recovered(dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let row = row_of(&manager, sent).expect("the row stays");
    let command = row.command().clone();
    assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
    let (journal, frames) = on_disk(dir);
    assert_eq!(
        frames.last().copied(),
        Some(sequence),
        "the journal on the disk"
    );
    let place = state::JournalPlace { journal, sequence };
    let version = manager
        .zones()
        .zone_view()
        .unwrap()
        .records_version(&id())
        .expect("a version");
    let named = |octets: [u8; 16]| -> String {
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    };
    assert!(
        matches!(row.result(), state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { place: at, version: Some(kept), .. },
            ..
        } if at.place() == place && named(kept.octets()) == version),
        "{:?}",
        row.result()
    );
    assert!(matches!(manager.head(&id()), Some(Head::At { place: at, .. }) if at == place));
    assert!(serves(&live, "h0.example.test."));
    assert!(health(&manager, &live).is_none());
    assert_eq!(manager.control.places_of(&command).unwrap(), [place]);
    assert_eq!(
        manager.control.get(&command).unwrap().unwrap().state,
        CommandState::Activated
    );
    let repeat = answer(&manager, sent, 300);
    assert!(
        matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 200
            && stored.etag.as_deref() == Some(format!("\"{version}\"").as_str())
            && String::from_utf8_lossy(&stored.body).contains(&version)),
        "{repeat:?}"
    );
    manager
        .zones()
        .submit_update(update("u9", add("z", 9)), UnixSeconds::new(310))
        .unwrap();
    assert_eq!(on_disk(dir).1.last().copied(), Some(sequence + 1));
    manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(340))
        .unwrap();
}

/// A crash after the journal is made and before the row: the next start serves the zone from an
/// empty journal, owes nothing, and the same key starts again and lands.
#[test]
fn a_crash_after_the_journal_leaves_an_empty_journal() {
    let (dir, manager, _live) = serving();
    let version = manager.zones().zone_view().unwrap().records_version(&id());
    assert!(version.is_some());
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Journal)));
    assert!(matches!(
        answer(&manager, &sent, 200),
        RecordChangeAnswer::Internal { .. }
    ));
    drop(manager);
    let (manager, live, _, recovered) = restarted_recovered(&dir);
    assert!(recovered.owed_records.is_empty());
    assert!(on_disk(&dir).1.is_empty(), "an empty journal");
    assert!(row_of(&manager, &sent).is_none(), "no row");
    assert!(manager.owed_barrier(&id()).is_none());
    // The empty journal holds no frame and no mark of the revision, so the start sets no head;
    // the next change opens the journal and appends at its first place.
    assert_eq!(manager.head(&id()), None);
    assert!(!serves(&live, "h0.example.test."));
    assert_eq!(
        manager.zones().zone_view().unwrap().records_version(&id()),
        version
    );
    let again = answer(&manager, &sent, 300);
    assert!(super::tests::landed(&again), "{again:?}");
    assert_eq!(on_disk(&dir).1, [1]);
}

/// A crash after the pending row and before the append: no frame at its place, so the next start
/// settles the row `failed` with the stored `500` `not-in-journal`, which a repeat of the key gets,
/// and the zone takes changes again.
#[test]
fn a_crash_after_the_row_settles_it_failed_at_the_next_start() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Row)));
    answer(&manager, &sent, 200);
    drop(manager);
    assert_eq!(on_disk(&dir).1, [1], "no frame of the change");
    let (manager, live, replayed, recovered) = restarted_recovered(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let row = row_of(&manager, &sent).expect("the row stays");
    let command = row.command().clone();
    assert_eq!(recovered.settled, std::slice::from_ref(&command));
    assert!(recovered.owed_records.is_empty());
    assert!(
        matches!(row.result(), state::RecordResult::Settled {
            settled: state::RecordSettled::Failed { place, status },
            ..
        } if place.place().sequence == 2 && status.get() == 500),
        "{:?}",
        row.result()
    );
    let kept = manager.control.get(&command).unwrap().unwrap();
    assert_eq!(kept.state, CommandState::Failed);
    assert_eq!(
        kept.problem.as_deref(),
        Some("the start found no frame of the change at its place in the journal")
    );
    let repeat = answer(&manager, &sent, 300);
    assert!(
        matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 500
            && String::from_utf8_lossy(&stored.body).contains("\"rule\":\"not-in-journal\"")),
        "{repeat:?}"
    );
    assert!(manager.owed_barrier(&id()).is_none());
    assert!(health(&manager, &live).is_none());
    manager
        .zones()
        .submit_update(update("u9", add("z", 9)), UnixSeconds::new(310))
        .unwrap();
    assert_eq!(on_disk(&dir).1, [1, 2], "the next update takes the place");
}

/// A panic right after the pending row holds its zone before the `500` answers: another key makes
/// no row and appends no frame, and an update of the zone is refused, while the other zone takes
/// changes. The next start settles the row `failed`, and the other key then lands. A panic before
/// the row holds nothing, and the next key lands.
#[test]
fn a_panic_after_the_pending_row_holds_its_zone_until_the_next_start() {
    let internal = |answer: &RecordChangeAnswer| {
        matches!(answer, RecordChangeAnswer::Internal { rule: "internal", detail }
            if detail == PANICKED)
    };
    let (dir, manager, _live) = served();
    let early = submission("example-test", "k0", None, "op");
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Journal)));
    assert!(internal(&answer(&manager, &early, 190)));
    assert!(row_of(&manager, &early).is_none());
    assert!(
        manager.owed_barrier(&id()).is_none(),
        "no row holds nothing"
    );
    let sent = submission("example-test", "k1", None, "op");
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Row)));
    let answered = answer(&manager, &sent, 200);
    assert!(internal(&answered), "{answered:?}");
    let row = row_of(&manager, &sent).expect("the pending row");
    assert!(matches!(row.result(), state::RecordResult::Pending { .. }));
    let before = on_disk(&dir);
    let other = submission("example-test", "k2", None, "op");
    let refused = answer(&manager, &other, 210);
    assert!(
        matches!(
            &refused,
            RecordChangeAnswer::Again {
                status: 503,
                rule: Some("unsettled"),
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(row_of(&manager, &other).is_none(), "no row of another key");
    assert_eq!(on_disk(&dir), before, "no frame");
    manager
        .zones()
        .submit_update(update("u2", add("b", 2)), UnixSeconds::new(220))
        .expect_err("the zone is held");
    manager
        .zones()
        .submit_update(other_command("o1", 3), UnixSeconds::new(230))
        .unwrap();
    drop(manager);
    let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
    let row = row_of(&manager, &sent).expect("the row stays");
    assert!(
        matches!(
            row.result(),
            state::RecordResult::Settled {
                settled: state::RecordSettled::Failed { .. },
                ..
            }
        ),
        "{:?}",
        row.result()
    );
    assert!(
        matches!(answer(&manager, &other, 300), RecordChangeAnswer::Stored(stored)
        if stored.status == 200)
    );
}

/// An update waits for the lock of the applier while a change of records panics after its pending row.
/// It gets the lock first, and the zone is held already: it writes no frame, and the next start settles
/// the row with no frame at its place.
/// Break: the landing holds nothing itself.
#[test]
fn a_writer_that_waits_in_a_panic_finds_the_zone_held() {
    let (dir, manager, _live) = served();
    let manager = Arc::new(manager);
    let sent = submission("example-test", "k1", None, "op");
    let (tells, hears) = std::sync::mpsc::channel();
    let own = Arc::clone(&manager);
    let waits = move |held: &ConfigManager| {
        let writer = std::thread::spawn(move || {
            let update = update("u2", add("b", 2));
            let done = own.zones().submit_update(update, UnixSeconds::new(210));
            done.is_ok()
        });
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while held.applier.waiting() == 0 {
            assert!(std::time::Instant::now() < end, "the update does not wait");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        tells.send(writer).unwrap();
    };
    BEFORE_START.with(|hook| hook.replace(Some(Box::new(waits))));
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Row)));
    let answered = answer(&manager, &sent, 200);
    assert!(
        matches!(&answered, RecordChangeAnswer::Internal { detail, .. } if detail == PANICKED),
        "{answered:?}"
    );
    let landed = hears.recv().unwrap().join().unwrap();
    assert!(!landed, "the update landed on the zone");
    assert_eq!(on_disk(&dir).1, [1], "no frame");
    drop(Arc::into_inner(manager).unwrap());
    let (manager, _live, replayed, _recovered) = restarted_recovered(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let row = row_of(&manager, &sent).expect("the row stays");
    let is_failed = matches!(
        row.result(),
        state::RecordResult::Settled {
            settled: state::RecordSettled::Failed { .. },
            ..
        }
    );
    assert!(is_failed, "{:?}", row.result());
}

/// A panic right after the append, with the frame of the change synced and the zone not published,
/// holds the zone as well, though its journal holds the frame: another key makes no row, and an
/// update of the zone is refused. The next start replays the frame and settles the row `applied`,
/// and a repeat of the key gets its `200`.
#[test]
fn a_panic_after_the_append_holds_its_zone_until_the_start_settles_it() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Append)));
    let answered = answer(&manager, &sent, 200);
    assert!(
        matches!(&answered, RecordChangeAnswer::Internal { rule: "internal", detail }
            if detail == PANICKED),
        "{answered:?}"
    );
    assert!(matches!(
        row_of(&manager, &sent).unwrap().result(),
        state::RecordResult::Pending { .. }
    ));
    let frames = on_disk(&dir).1;
    assert_eq!(frames, [1, 2], "the frame of the change is in the journal");
    let other = submission("example-test", "k2", None, "op");
    assert!(matches!(
        answer(&manager, &other, 210),
        RecordChangeAnswer::Again {
            status: 503,
            rule: Some("unsettled"),
            ..
        }
    ));
    assert!(row_of(&manager, &other).is_none(), "no row of another key");
    manager
        .zones()
        .submit_update(update("u2", add("b", 2)), UnixSeconds::new(220))
        .expect_err("the zone is held");
    assert_eq!(on_disk(&dir).1, frames, "no frame more");
    drop(manager);
    applied_after_restart(&dir, &sent, 2);
}

/// A panic after the settlement holds nothing: the change landed and the ledger has its answer,
/// which a repeat of the key gets, and the zone takes the next change.
#[test]
fn a_panic_after_the_settlement_holds_nothing() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Settled)));
    let answered = answer(&manager, &sent, 200);
    assert!(matches!(
        &answered,
        RecordChangeAnswer::Internal {
            rule: "internal",
            ..
        }
    ));
    assert!(manager.owed_barrier(&id()).is_none(), "nothing held");
    let repeat = answer(&manager, &sent, 210);
    assert!(
        matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 200),
        "{repeat:?}"
    );
    let more = super::tests::submission_of("example-test", "k2", None, "op", super::tests::adds(2));
    let next = answer(&manager, &more, 220);
    assert!(
        matches!(&next, RecordChangeAnswer::Stored(stored) if stored.status == 200),
        "{next:?}"
    );
    assert_eq!(on_disk(&dir).1, [1, 2, 3]);
}

/// After a panic, a row of the key that does not read holds every zone, because nothing says which
/// journal its change can change.
#[cfg(debug_assertions)]
#[test]
fn a_row_that_does_not_read_after_a_panic_holds_every_zone() {
    let (_dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    assert!(matches!(
        answer(&manager, &sent, 200),
        RecordChangeAnswer::Stored(_)
    ));
    let command = row_of(&manager, &sent).unwrap().command().clone();
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "DROP TRIGGER record_change_zone_stays_on_delete;
             DELETE FROM command_zones WHERE command = '{command}';"
        ))
        .unwrap();
    assert!(manager.owed_barrier(&id()).is_none());
    let answered = manager.quarantine(&sent);
    assert!(matches!(
        &answered,
        RecordChangeAnswer::Internal {
            rule: "internal",
            ..
        }
    ));
    let other = zone::ZoneId::new("other-test").unwrap();
    for zone in [id(), other] {
        assert!(manager.owed_barrier(&zone).is_some(), "{zone} is held");
    }
}

/// A crash in the middle of the write of the frame leaves it torn: the start cuts the torn frame,
/// serves the zone without the change, and settles the row `failed` with `not-in-journal` once the
/// cut is synced. Where the cut fails, the zone stops for its journal, and the row stays pending,
/// held at sequence 1, until the next start, which cuts it and settles the row.
#[test]
fn a_torn_frame_is_cut_and_its_row_settled() {
    for cut in [true, false] {
        let (dir, manager, _live) = served();
        let sent = submission("example-test", "k1", None, "op");
        CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
        answer(&manager, &sent, 200);
        drop(manager);
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes[..bytes.len() - 3]).unwrap();
        if !cut {
            crate::command::journal::hooks::updates::FAIL_START_CUT.with(|fail| fail.set(true));
        }
        let (manager, live, replayed, recovered) = restarted_recovered(&dir);
        let row = row_of(&manager, &sent).expect("the row stays");
        let command = row.command().clone();
        assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
        assert!(!serves(&live, "h0.example.test."), "{cut}");
        match cut {
            true => {
                assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
                assert!(
                    matches!(
                        row.result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Failed { .. },
                            ..
                        }
                    ),
                    "{:?}",
                    row.result()
                );
                assert_eq!(
                    manager
                        .control
                        .get(&command)
                        .unwrap()
                        .unwrap()
                        .problem
                        .as_deref(),
                    Some("the start cut a torn frame at its place in the journal")
                );
                let repeat = answer(&manager, &sent, 300);
                assert!(
                    matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 500),
                    "{repeat:?}"
                );
                assert!(manager.owed_barrier(&id()).is_none());
                let (journal, frames) = on_disk(&dir);
                assert_eq!(frames, [1]);
                assert!(matches!(manager.head(&id()), Some(Head::At { place, .. })
                    if place == state::JournalPlace { journal, sequence: 1 }));
                manager
                    .zones()
                    .submit_update(update("u9", add("z", 9)), UnixSeconds::new(310))
                    .unwrap();
                assert_eq!(on_disk(&dir).1, [1, 2]);
            }
            false => {
                assert!(replayed.stopped.iter().any(|(zone, _)| *zone == id()));
                assert!(matches!(row.result(), state::RecordResult::Pending { .. }));
                // A restart of this build clears it, so the wait says so, and the next start cuts
                // the frame and settles the row.
                let (_, reason) = manager.owed_barrier(&id()).expect("held");
                assert!(reason.contains("which the next start decides"), "{reason}");
                assert!(!reason.contains("later build"), "{reason}");
                drop((manager, live));
                let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
                let row = row_of(&manager, &sent).expect("the row stays");
                assert!(
                    matches!(
                        row.result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Failed { .. },
                            ..
                        }
                    ),
                    "{:?}",
                    row.result()
                );
                assert!(manager.owed_barrier(&id()).is_none());
            }
        }
    }
}

/// A crash after a whole frame and before the publish: the start replays the frame, so the zone
/// serves the change, and settles the row `applied` at sequence 2.
#[test]
fn a_whole_frame_is_served_and_its_row_settled() {
    let (dir, manager, live) = served();
    let sent = submission("example-test", "k1", None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &sent, 200);
    assert!(!serves(&live, "h0.example.test."), "not published");
    drop(manager);
    applied_after_restart(&dir, &sent, 2);
}

/// A crash right after the highest witness of a whole frame, whose settlement the ledger did not
/// take: from the disk alone, the frame, the witness and the pending row are there, and the
/// start serves the change and settles the row `applied` at sequence 2.
#[test]
fn a_witnessed_frame_is_served_and_its_row_settled() {
    let (dir, manager, _live) = served();
    let sent = submission("example-test", "k1", None, "op");
    FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Witness)));
    answer(&manager, &sent, 200);
    assert_eq!(
        CRASH_AFTER.with(std::cell::Cell::get),
        None,
        "the crash came at the witness"
    );
    drop(manager);
    let (journal, frames) = on_disk(&dir);
    assert_eq!(frames, [1, 2]);
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    assert_eq!(control.highest_sequence(journal).unwrap(), Some(2));
    drop(control);
    applied_after_restart(&dir, &sent, 2);
}

/// An `applied` row whose frame is gone: the lost reading of the start stops the zone, whose
/// reason in the health report names the lost journal. Nothing is owed: the row stays `applied`
/// at its place, and its command `activated`.
#[test]
fn an_applied_row_with_no_frame_stops_the_zone() {
    let (dir, manager, _live) = served();
    let before = std::fs::read(journal(&dir)).unwrap();
    let sent = submission("example-test", "k1", None, "op");
    assert!(super::tests::landed(&answer(&manager, &sent, 200)));
    let place = manager
        .control
        .places_of(&row_of(&manager, &sent).unwrap().command().clone());
    let place = place.unwrap()[0];
    drop(manager);
    std::fs::write(journal(&dir), &before).unwrap();
    let (manager, live, _, recovered) = restarted_recovered(&dir);
    assert!(recovered.owed_records.is_empty());
    let (state, reason) = health(&manager, &live).expect("named");
    assert_eq!(state, ZoneState::Stopped, "{reason}");
    assert!(reason.contains("journal"), "{reason}");
    assert!(manager.owed_barrier(&id()).is_none());
    let row = row_of(&manager, &sent).expect("the row stays");
    assert!(
        matches!(row.result(), state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { place: kept, .. },
            ..
        } if kept.place() == place),
        "{:?}",
        row.result()
    );
    let command = manager.control.get(row.command()).unwrap().unwrap();
    assert_eq!(command.state, CommandState::Activated);
    manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(340))
        .unwrap();
}

/// Every zone held for a row of a change of records that does not read: the one entry of every
/// zone, `Owed::Unread`, each head `Unsettled`, no version of the records of either zone in the
/// view, the barrier of each zone with no command, and a client update to each zone refused.
#[cfg(debug_assertions)]
fn every_zone_held_unread(manager: &ConfigManager, case: &str) {
    use crate::command::journal::updates::tests::{add, command as update, other_command};
    let owed = manager.owed.lock().unwrap().clone();
    assert!(
        matches!(
            owed.iter().collect::<Vec<_>>().as_slice(),
            [(None, crate::command::Owed::Unread { row })] if !row.is_empty()
        ),
        "{case}: {owed:?}"
    );
    let heads = manager.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 2, "{case}: {heads:?}");
    assert!(
        heads
            .values()
            .all(|head| matches!(head, Head::Unsettled { .. })),
        "{case}: {heads:?}"
    );
    let view = manager.zones().zone_view().unwrap();
    for zone in ["example-test", "other-test"] {
        let zone_id = zone::ZoneId::new(zone).unwrap();
        assert_eq!(view.records_version(&zone_id), None, "{case}, {zone}");
        let (command, reason) = manager.owed_barrier(&zone_id).unwrap();
        assert_eq!(command, None, "{case}, {zone}");
        assert!(reason.contains("does not read"), "{case}, {zone}: {reason}");
    }
    for (zone, refused) in [
        (
            "example-test",
            manager
                .zones()
                .submit_update(update("u9", add("y", 8)), UnixSeconds::new(310)),
        ),
        (
            "other-test",
            manager
                .zones()
                .submit_update(other_command("o1", 7), UnixSeconds::new(300)),
        ),
    ] {
        let refused = refused.expect_err("every zone is held");
        assert!(
            refused.to_string().contains("does not read"),
            "{case}, {zone}: {refused}"
        );
    }
}

/// A row of the key that turns unreadable after the lookup of step 3, as another writer of the
/// ledger leaves it, holds every zone where the lock meets it, and the answer is `500`
/// `row-unread`: at the admission of a row that writes a journal, at the start of a row that writes
/// none (a refusal of the precondition), and at the start of a pending row.
#[cfg(debug_assertions)]
#[test]
fn a_row_that_turns_unreadable_under_the_lock_holds_every_zone() {
    use crate::command::journal::updates::tests::{
        add, add_room_zone, command as update, other_command,
    };
    for case in ["admission", "settled", "start"] {
        let (dir, manager, _live) = serving();
        add_room_zone(&manager);
        manager
            .zones()
            .submit_update(update("u0", add("z", 9)), UnixSeconds::new(100))
            .unwrap();
        manager
            .zones()
            .submit_update(other_command("o0", 6), UnixSeconds::new(101))
            .unwrap();
        let path = dir
            .path()
            .join("state")
            .join(crate::ZONES_DIR)
            .join("example-test")
            .join(zone_store::journal::FILE);
        let journal = super::tests::made_journal(&path);
        let sent = match case {
            "settled" => submission("example-test", "k1", Some("\"not-the-version\""), "op"),
            _ => submission("example-test", "k1", None, "op"),
        };
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook: super::BeforeAdmission = {
            let (sent, ran) = (sent.clone(), std::rc::Rc::clone(&ran));
            Box::new(move |manager: &ConfigManager| {
                ran.set(true);
                let state::RecordStarted::New(command) =
                    super::tests::start(manager, &sent, 150, |_| super::tests::pending_at(journal))
                else {
                    panic!("a new row");
                };
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch(&format!(
                        "DROP TRIGGER record_change_zone_stays_on_delete;
                         DELETE FROM command_zones WHERE command = '{command}';"
                    ))
                    .unwrap();
            })
        };
        match case {
            "start" => crate::command::journal::hooks::submit::BEFORE_START
                .with(|before| *before.borrow_mut() = Some(hook)),
            _ => super::BEFORE_ADMISSION.with(|before| *before.borrow_mut() = Some(hook)),
        }
        let answered = answer(&manager, &sent, 200);
        assert!(ran.get(), "{case}: the hook ran");
        assert!(
            matches!(
                &answered,
                RecordChangeAnswer::Internal {
                    rule: "row-unread",
                    ..
                }
            ),
            "{case}: {answered:?}"
        );
        every_zone_held_unread(&manager, case);
    }
}

/// The zone that a pending row of another writer holds is the one of its journal, as the start
/// decides it: where the ledger gives exactly that zone for its command, that zone alone, so a
/// request of another zone under the key holds the row's zone and not its own. A journal of another
/// zone, and a zone that is no zone id, hold every zone. A row whose command has no zone, or two,
/// does not read in `state` at all: the request answers `500` `row-unread`, and as nothing says
/// which journal the row can change, every zone is held.
#[cfg(debug_assertions)]
#[test]
fn the_zone_that_a_pending_row_holds_is_the_one_of_its_journal() {
    use crate::command::journal::updates::tests::{
        add, add_room_zone, command as update, other_command,
    };
    for case in [
        "its zone",
        "another journal",
        "no zone",
        "no zone id",
        "two zones",
    ] {
        let (dir, manager, _live) = serving();
        add_room_zone(&manager);
        manager
            .zones()
            .submit_update(update("u0", add("z", 9)), UnixSeconds::new(100))
            .unwrap();
        manager
            .zones()
            .submit_update(other_command("o0", 6), UnixSeconds::new(101))
            .unwrap();
        let journal_of = |name: &str| {
            let path = dir
                .path()
                .join("state")
                .join(crate::ZONES_DIR)
                .join(name)
                .join(zone_store::journal::FILE);
            super::tests::made_journal(&path)
        };
        let journal = match case {
            "another journal" => journal_of("other-test"),
            _ => journal_of("example-test"),
        };
        let state::RecordStarted::New(command) = super::tests::start(
            &manager,
            &submission("example-test", "k1", None, "op"),
            150,
            |_| super::tests::pending_at(journal),
        ) else {
            panic!("a new row");
        };
        let damage = match case {
            "no zone" => format!(
                "DROP TRIGGER record_change_zone_stays_on_delete;
                 DELETE FROM command_zones WHERE command = '{command}';"
            ),
            "two zones" => format!(
                "DROP TRIGGER record_change_zone_stays_on_insert;
                 INSERT INTO command_zones (command, zone) VALUES ('{command}', 'other-test');"
            ),
            "no zone id" => format!(
                "DROP TRIGGER record_change_zone_stays_on_update;
                 UPDATE command_zones SET zone = 'Not A Zone!' WHERE command = '{command}';"
            ),
            _ => String::new(),
        };
        manager
            .control
            .lock_for_tests()
            .execute_batch(&damage)
            .unwrap();
        let other =
            super::tests::submission_of("other-test", "k1", None, "op", super::tests::adds(1));
        let answered = answer(&manager, &other, 200);
        if case == "no zone" || case == "two zones" {
            assert!(
                matches!(
                    &answered,
                    RecordChangeAnswer::Internal {
                        rule: "row-unread",
                        ..
                    }
                ),
                "{case}: {answered:?}"
            );
            every_zone_held_unread(&manager, case);
            continue;
        }
        assert!(
            matches!(&answered, RecordChangeAnswer::KeyReused { command: held, .. } if *held == command),
            "{case}: {answered:?}"
        );
        let held: Vec<Option<zone::ZoneId>> =
            manager.owed.lock().unwrap().keys().cloned().collect();
        let other_id = zone::ZoneId::new("other-test").unwrap();
        match case {
            "its zone" => {
                assert_eq!(held, [Some(id())], "{case}");
                assert!(manager.owed_barrier(&other_id).is_none());
                manager
                    .zones()
                    .submit_update(other_command("o1", 7), UnixSeconds::new(300))
                    .unwrap();
            }
            _ => {
                assert_eq!(held, [None], "{case}");
                assert!(manager.owed_barrier(&other_id).is_some(), "{case}");
                assert!(
                    manager
                        .zones()
                        .submit_update(other_command("o1", 7), UnixSeconds::new(300))
                        .is_err(),
                    "{case}"
                );
            }
        }
        let refused = manager
            .zones()
            .submit_update(update("u9", add("y", 8)), UnixSeconds::new(310))
            .expect_err("the row's zone is held");
        assert!(
            refused.to_string().contains("owes the result"),
            "{case}: {refused}"
        );
    }
}

/// A change of a note alone that a panic stops right after its append is applied at the next start:
/// the zone keeps its serial, as a frame of notes alone does, it serves the comment of the note,
/// the row keeps one outcome of the list `notes` (the octet 13), and a repeat of the key gets the
/// body that the start built from the row, written out here.
#[test]
fn a_note_alone_stopped_after_its_append_lands_at_the_next_start() {
    let (dir, manager, live) = served();
    let a = dns_proto::Record::new(
        dns_proto::Name::from_text("a.example.test.").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 1].into()),
    );
    let zone_of = |live: &Live| {
        live.load()
            .zones
            .iter()
            .find(|zone| zone.id() == &id())
            .unwrap()
            .clone()
    };
    let serial = zone_of(&live).soa().serial;
    let lists = zone::Lists {
        notes: vec![zone::Note {
            item: zone::Item::new(a.name.clone(), a.rdata.clone()),
            comment: zone::NoteField::Set(String::from("the a")),
            expires_at: zone::NoteField::Keep,
        }],
        ..zone::Lists::default()
    };
    let sent = super::tests::submission_of("example-test", "k1", None, "op", lists);
    PANIC_AFTER.with(|panic| panic.set(Some(LandStep::Append)));
    let answered = answer(&manager, &sent, 200);
    assert!(
        matches!(
            &answered,
            RecordChangeAnswer::Internal {
                rule: "internal",
                ..
            }
        ),
        "{answered:?}"
    );
    drop(manager);
    let (manager, live, replayed, _) = restarted_recovered(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    let zone = zone_of(&live);
    assert_eq!(zone.soa().serial, serial, "a note alone keeps the serial");
    assert_eq!(
        zone.comment_of(&a).map(zone::RecordComment::as_str),
        Some("the a")
    );
    let row = row_of(&manager, &sent).expect("the row");
    let state::RecordResult::Settled {
        settled:
            state::RecordSettled::Applied {
                outcomes,
                version: Some(version),
                ..
            },
        ..
    } = row.result()
    else {
        panic!("{:?}", row.result());
    };
    assert_eq!(
        outcomes.lines(),
        [state::RecordOutcome {
            list: state::RecordList::Notes,
            acted: true
        }]
    );
    assert_eq!(outcomes.serial(), serial);
    let version: String = version
        .octets()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let RecordChangeAnswer::Stored(stored) = answer(&manager, &sent, 300) else {
        panic!("a stored answer");
    };
    assert_eq!(
        String::from_utf8(stored.body).unwrap(),
        format!(
            "{{\"command\":\"{}\",\"result\":\"applied\",\"version\":\"{version}\",\
             \"serial\":{serial},\"outcomes\":{{\"add\":[],\"remove\":[],\"turn_off\":[],\
             \"turn_on\":[],\"set_ttl\":[],\"notes\":[\"applied\"]}}}}",
            row.command().as_str()
        )
    );
}
