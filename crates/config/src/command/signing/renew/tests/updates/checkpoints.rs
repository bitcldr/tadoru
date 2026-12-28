//! A checkpoint of a zone that is signed or held, by hand and by the timer, and the prune after it.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Instant;

use tadoru_core::rights::Authority;

use super::super::open::left_open;
use super::*;
use crate::command::journal::updates::tests::{await_prune_lock, generation};
use crate::command::prune::journal_prune::{AFTER_COPY, DUE_AT_ONE};
use crate::command::signing::guard::tests::hold;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks as turns;
use crate::command::zone_files::checkpoint::{Checkpointed, HandCheckpoint, JournalCount};
use crate::command::{CRASH_BEFORE, CrashBefore, Pruned};

/// All that a client or a secondary can see of the zone, and what stands for it in the store.
#[derive(Debug, PartialEq)]
struct Seen {
    /// Each served record in the form of the wire, with its signatures.
    records: Vec<Vec<u8>>,
    /// The serial of the clients and the one of the records.
    serials: (Result<u32, String>, u32),
    files: [Option<Vec<u8>>; 2],
    row: state::WitnessRow,
}

fn by() -> crate::command::By {
    (
        crate::command::tests::by_hand(),
        Authority::Socket,
        tadoru_core::Acting::server(),
    )
}

/// The checkpoint by hand with the key `name`.
pub(super) fn keyed(manager: &ConfigManager, name: &str) -> Result<HandCheckpoint, CommandError> {
    let (name, at) = (CommandId::new(name).unwrap(), UnixSeconds::new(NOW + 80));
    manager.zones().checkpoint_keyed(&id(), name, by(), at)
}

/// One tick of the timer after `minutes`.
pub(super) fn tick(
    manager: &ConfigManager,
    minutes: u64,
) -> Option<Result<Checkpointed, CommandError>> {
    let at = Instant::now() + Duration::from_secs(60 * minutes);
    let ran = manager
        .zones()
        .run_one_due_checkpoint(UnixSeconds::new(NOW + 80), at, false);
    ran.map(|(zone, done)| {
        assert_eq!(zone, id());
        done
    })
}

pub(super) fn is_made<T: std::fmt::Debug>(done: &Result<T, CommandError>) -> bool {
    format!("{done:?}").contains("Made(")
}

impl Updated {
    fn seen(&self, fixture: &Fixture) -> Seen {
        let zone = self.run.zone();
        Seen {
            records: zone.transferable(),
            serials: (self.run.serves(), zone.soa().serial.value()),
            files: fixture.octets(),
            row: fixture.row(),
        }
    }

    /// Each update makes the zone due for the timer.
    pub(super) fn is_due_at_one(&self) {
        crate::set_checkpoint_limits_for_tests(&self.run.manager, 0, u64::MAX);
    }

    pub(super) fn due(&self) -> (usize, usize) {
        let checkpoints = self.run.manager.checkpoints.lock().unwrap();
        (checkpoints.due.len(), checkpoints.failed.len())
    }

    fn revision(&self) -> Option<tadoru_core::Revision> {
        self.run.manager.generations.current().unwrap()
    }
}

/// How many transactions a start replays onto the files of the zone.
fn past_the_files(server: &Updated) -> u64 {
    let counts = server.run.manager.zones().journal_transactions();
    match counts[&id()] {
        JournalCount::Count(count) => count,
        JournalCount::Unknown => panic!("the count is not known"),
    }
}

/// A checkpoint writes the records of the operator into the file, and no octet of what the clients
/// and the secondaries get changes: no version, no serial, no row. It needs no key, and a restart
/// serves the same. The next update takes the next serial of each kind.
/// Breaks: the refusal of a signed zone by hand. The timer drops a signed zone. The checkpoint signs.
#[test]
fn a_checkpoint_changes_nothing_that_is_served() {
    for by_timer in [false, true] {
        for updates in [1, 3] {
            let says = (by_timer, updates);
            let (fixture, keys, serial) = signed();
            let server = Updated::of(&fixture, &keys);
            for step in 0..updates {
                let done = server.send(&format!("b{step}"), 9);
                assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
            }
            drop(server);
            let server = Updated::of(&fixture, &[]);
            let (before, revision) = (server.seen(&fixture), server.revision());
            assert_eq!(before.serials.0, Ok(serial + updates), "{says:?}");
            if by_timer {
                server.is_due_at_one();
                let place = server.head_place();
                server.run.manager.note_due(&id(), place, Instant::now());
                let made = tick(&server.run.manager, 1).unwrap();
                assert!(is_made(&made), "{says:?}: {made:?}");
                assert_eq!(server.due(), (0, 0), "{says:?}");
            } else {
                let made = keyed(&server.run.manager, "c").map(|done| done.checkpointed);
                assert!(is_made(&made), "{says:?}: {made:?}");
                let again = keyed(&server.run.manager, "c").map(|done| done.checkpointed);
                assert_eq!(format!("{again:?}"), format!("{made:?}"), "{says:?}");
            }
            assert!(server.revision() > revision, "{says:?}");
            assert_eq!(server.seen(&fixture), before, "{says:?}");
            assert_eq!(past_the_files(&server), 0, "{says:?}");
            let config = fixture.dir.path().join("config");
            let text = std::fs::read_to_string(config.join("zones/example-test/records.zone"));
            let text = text.unwrap();
            for step in 0..updates {
                assert!(text.contains(&format!("b{step}")), "{text}");
            }
            for signer in ["RRSIG", "DNSKEY", "NSEC"] {
                assert!(!text.contains(signer), "{signer}: {text}");
            }
            drop(server);

            let server = Updated::of(&fixture, &keys);
            assert_eq!(server.seen(&fixture), before, "{says:?}");
            let done = server.send("e", 9);
            assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
            assert_eq!(server.run.serves(), Ok(serial + updates + 1), "{says:?}");
        }
    }
}

/// A zone in a hold answers nothing, and its checkpoint still writes its updates into the files.
/// Break: a held zone is refused.
#[test]
fn a_held_zone_takes_a_checkpoint() {
    for by_timer in [false, true] {
        let (fixture, keys, _) = signed();
        let server = Updated::of(&fixture, &keys);
        assert!(server.send("b", 9).is_ok());
        drop(server);
        hold(&fixture.dir, APEX);
        let server = Updated::of(&fixture, &keys);
        let before = server.seen(&fixture);
        let made = match by_timer {
            true => {
                server.is_due_at_one();
                let place = server.head_place();
                server.run.manager.note_due(&id(), place, Instant::now());
                tick(&server.run.manager, 1).unwrap()
            }
            false => keyed(&server.run.manager, "c").map(|done| done.checkpointed),
        };
        assert!(is_made(&made), "{by_timer}: {made:?}");
        assert_eq!(server.seen(&fixture), before, "{by_timer}");
        assert_eq!(past_the_files(&server), 0, "{by_timer}");
    }
}

impl Updated {
    /// The last place of the journal that this process knows.
    fn known_place(&self) -> state::JournalPlace {
        use crate::command::journal::updates::Head;
        match self.run.manager.head(&id()) {
            Some(Head::At { place, .. } | Head::Unsettled { known: place }) => place,
            None => panic!("the zone has no head"),
        }
    }

    fn head_place(&self) -> state::JournalPlace {
        let Some(crate::command::journal::updates::Head::At { place, .. }) =
            self.run.manager.head(&id())
        else {
            panic!("the zone has no head");
        };
        place
    }
}

/// The server stops at each step of a checkpoint. The next start serves the same octets, no command
/// waits, and the zone takes a checkpoint and an update.
/// Break: the start leaves a command open that stopped before its stage, and does not write it off.
#[test]
fn a_stop_at_each_step_of_a_checkpoint_loses_nothing() {
    for step in [
        CrashBefore::Record,
        CrashBefore::Stage,
        CrashBefore::Mark,
        CrashBefore::Rows,
        CrashBefore::Flip,
        CrashBefore::Projection,
    ] {
        let (fixture, keys, serial) = signed();
        let server = Updated::of(&fixture, &keys);
        assert!(server.send("b", 9).is_ok());
        let before = server.seen(&fixture);
        CRASH_BEFORE.set(Some(step));
        let stopped = catch_unwind(AssertUnwindSafe(|| keyed(&server.run.manager, "c")));
        assert!(stopped.is_err(), "{step:?}");
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.seen(&fixture), before, "{step:?}");
        assert!(server.has("b"), "{step:?}");
        let waits = server.run.manager.control.unfinished().unwrap();
        assert!(waits.is_empty(), "{step:?}: {waits:?}");
        let done = keyed(&server.run.manager, "c2");
        assert!(done.is_ok(), "{step:?}: {done:?}");
        assert_eq!(past_the_files(&server), 0, "{step:?}");
        assert_eq!(server.seen(&fixture), before, "{step:?}");
        assert!(server.send("e", 9).is_ok(), "{step:?}");
        assert_eq!(server.run.serves(), Ok(serial + 2), "{step:?}");
    }
}

/// A checkpoint waits for each earlier write of the zone that is not at its end. By hand it is refused
/// with no row and no revision, so the same key works later. The timer keeps the zone, with no failure,
/// and takes it at the next tick after the end.
/// Breaks: the open write is not asked. The key keeps the refusal.
#[test]
fn a_checkpoint_waits_for_the_write_before_it() {
    for case in ["renewal", "row", "append", "ledger", "freeze"] {
        let (fixture, keys, _) = signed();
        let server = Updated::of(&fixture, &keys);
        assert!(server.send("a1", 9).is_ok());
        server.is_due_at_one();
        let manager = &server.run.manager;
        let place = server.head_place();
        manager.note_due(&id(), place, Instant::now());
        let root = fixture.root();
        match case {
            // The version serves, and its file waits for its name.
            "renewal" => {
                left_open(&server.run, T0 + 20 * DAY, true);
                let path = fixture.path(Which::Committed);
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
                assert!(server.run.settle().is_empty());
            }
            "row" => {
                let done = server.send_by("b", 9, &|| {
                    in_state(&root, NO_ROW);
                    Some(server.shares.one())
                });
                assert!(is_not_known(&done), "{done:?}");
            }
            "append" | "freeze" => {
                FAIL_NEXT_SYNC.set(true);
                RETRACT_FAILS_AT.set(Some(0));
                match case {
                    "append" => assert!(is_not_known(&server.send("b", 9))),
                    _ => drop(super::freezes::freeze(manager, "f").unwrap_err()),
                }
                RETRACT_FAILS_AT.set(Some(0));
            }
            _ => {
                server.ledger(&stops("UPDATE OF state", "TRUE"));
                let done = server.send("b", 9);
                assert!(is_not_known(&done), "{done:?}");
            }
        }
        // A freeze makes a checkpoint first, which takes the zone out of the queue.
        manager.note_due(&id(), place, Instant::now());
        let revision = server.revision();
        let refused = keyed(manager, "c").unwrap_err();
        assert!(
            !matches!(refused, CommandError::Invalid(_)),
            "{case}: {refused}"
        );
        assert!(!server.has_row("c"), "{case}");
        match case {
            "append" | "freeze" => RETRACT_FAILS_AT.set(Some(0)),
            _ => {}
        }
        let ran = tick(manager, 1);
        assert!(ran.is_none(), "{case}: {ran:?}");
        assert_eq!((server.due(), server.revision()), ((1, 0), revision));
        match case {
            "renewal" => std::fs::remove_dir(fixture.path(Which::Committed)).unwrap(),
            "row" => state(&fixture, "DROP TRIGGER no_row"),
            "append" | "freeze" => RETRACT_FAILS_AT.set(None),
            "ledger" => server.ledger("DROP TRIGGER stops_b"),
            _ => {}
        }
        let made = tick(manager, 3).map(|done| is_made(&done));
        assert_ne!(made, Some(false), "{case}");
        let by_hand = keyed(manager, "c");
        assert!(by_hand.is_ok(), "{case}: {by_hand:?}");
        assert_eq!(past_the_files(&server), 0, "{case}");
        assert_eq!(server.due(), (0, 0), "{case}");
        assert_eq!(server.run.serves(), Ok(fixture.serial()), "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
    }
}

/// An update of a zone is in its run. Another one lands beside it, and the ledger does not take its end.
/// The run hides nothing of that: the timer keeps the zone and makes no revision.
/// Break: a zone with a run owes nothing.
#[test]
fn a_late_end_beside_a_run_holds_the_checkpoint() {
    let (fixture, keys, serial) = signed();
    let server = Rc::new(Updated::of(&fixture, &keys));
    assert!(server.send("a1", 9).is_ok());
    server.is_due_at_one();
    let looks = Rc::new(Cell::new(0));
    let (own, looked) = (Rc::clone(&server), Rc::clone(&looks));
    turns::set_budget(Some(TurnBudget::of_records(0)));
    turns::before_each_run(move |manager| {
        looked.set(looked.get() + 1);
        if looked.get() > 1 {
            return;
        }
        own.ledger(&stops("UPDATE OF state", "TRUE"));
        let done = own.send("b", 9);
        assert!(is_not_known(&done), "{done:?}");
        let revision = own.revision();
        manager.note_due(&id(), own.known_place(), Instant::now());
        let held = manager.hold_for(crate::command::applying::Purpose::Write);
        let settled = held.unwrap().locked().settle_for_files(&id());
        assert!(settled.is_err());
        let ran = tick(manager, 1);
        assert!(ran.is_none(), "{ran:?}");
        assert_eq!((own.due(), own.revision()), ((1, 0), revision));
        own.ledger("DROP TRIGGER stops_b");
    });
    let hooked = Hooked;
    let done = server.send("c", 9);
    drop(hooked);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert!(looks.get() > 0, "no run came");
    assert_eq!(server.run.serves(), Ok(serial + 3));
    let made = tick(&server.run.manager, 2).unwrap();
    assert!(is_made(&made), "{made:?}");
    assert_eq!(past_the_files(&server), 0);
}

/// A freeze whose frame was taken back waits for the next start alone. No key keeps the refusal of a
/// checkpoint for it, and the timer keeps the zone, also after a later update.
/// Breaks: the key keeps it, as for a zone that is not signed. The timer asks for the open write alone.
#[test]
fn no_key_keeps_the_wait_of_a_checkpoint() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    assert!(server.send("b", 9).is_ok());
    STOP_AFTER.set(Some(Step::Append));
    let manager = &server.run.manager;
    catch_unwind(AssertUnwindSafe(|| super::freezes::freeze(manager, "f"))).unwrap_err();
    server.ledger(&stops("UPDATE OF state", "TRUE"));
    server.settle();
    server.ledger("DROP TRIGGER stops_b");
    let refused = keyed(manager, "c").unwrap_err();
    assert!(
        matches!(refused, CommandError::NotSettled { .. }),
        "{refused:?}"
    );
    assert!(!server.has_row("c"));
    server.is_due_at_one();
    assert!(server.send("d", 9).is_ok());
    let revision = server.revision();
    let ran = tick(manager, 1);
    assert!(ran.is_none(), "{ran:?}");
    assert_eq!((server.due(), server.revision()), ((1, 0), revision));
    drop(server);
    let server = Updated::of(&fixture, &keys);
    // The freeze wrote the files before its frame.
    let done = keyed(&server.run.manager, "c");
    assert!(done.is_ok(), "{done:?}");
    assert_eq!(past_the_files(&server), 0);
}

/// The timer stops inside the server while it ends the write before the checkpoint. The zone stays due,
/// also where only the room of the set asks for it.
/// Break: the timer keeps the zone from the checkpoint on alone.
#[test]
fn a_stop_in_the_end_of_an_earlier_write_keeps_the_zone_due() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let manager = &server.run.manager;
    STOP_AFTER.set(Some(Step::Frame));
    catch_unwind(AssertUnwindSafe(|| server.send("b", 9))).unwrap_err();
    let place = server.known_place();
    manager.note_room(&id(), place, Instant::now());
    STOP_AFTER.set(Some(Step::Row));
    catch_unwind(AssertUnwindSafe(|| tick(manager, 1))).unwrap_err();
    assert_eq!(server.due(), (1, 0));
    let made = tick(manager, 2).unwrap();
    assert!(is_made(&made), "{made:?}");
    assert_eq!(past_the_files(&server), 0);
    assert_eq!(server.run.serves(), Ok(serial + 1));
}

/// A zone waited for the whole time that it gives way to updates, and its earlier write is open at that
/// tick. It takes its checkpoint at the next tick after the end, also beside waiting updates.
/// Break: the zone gets a new moment.
#[test]
fn a_checkpoint_that_waits_keeps_its_place_in_the_queue() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    let manager = &server.run.manager;
    assert!(server.send("a1", 9).is_ok());
    let since = Instant::now();
    manager.note_room(&id(), server.head_place(), since);
    FAIL_NEXT_SYNC.set(true);
    RETRACT_FAILS_AT.set(Some(0));
    assert!(is_not_known(&server.send("b", 9)));
    let ticks = |seconds: u64| {
        let at = since + Duration::from_secs(seconds);
        let zones = manager.zones();
        zones.run_one_due_checkpoint(UnixSeconds::new(NOW + 80), at, true)
    };
    let wait = crate::command::zone_files::checkpoint::CHECKPOINT_WAIT_SECONDS;
    RETRACT_FAILS_AT.set(Some(0));
    assert!(ticks(wait).is_none());
    assert_eq!(server.due(), (1, 0));
    RETRACT_FAILS_AT.set(None);
    let (_, made) = ticks(wait + 60).unwrap();
    assert!(is_made(&made), "{made:?}");
}

/// With the server stopped, a signed or a held zone takes no checkpoint, and the words say what to do.
/// Break: the words of a zone that nothing can take.
#[test]
fn a_checkpoint_with_the_server_stopped_says_to_start_it() {
    for is_held in [false, true] {
        let (fixture, ..) = signed();
        if is_held {
            hold(&fixture.dir, APEX);
        }
        let earlier = (fixture.octets(), frames(&fixture));
        let roots = crate::command::tests::roots_of(&fixture.dir);
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::new(settings::live::Live::starting()));
        let at = UnixSeconds::new(NOW + 80);
        let done = manager
            .stopped()
            .checkpoint_with_server_stopped(&id(), by(), at);
        let refused = done.unwrap_err().to_string();
        assert!(refused.contains("Start the server"), "{is_held}: {refused}");
        assert_eq!((fixture.octets(), frames(&fixture)), earlier, "{is_held}");
    }
}

/// The hooks of a turn, which go with it.
struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        turns::clear();
    }
}

/// A checkpoint in each run of an update. The first one takes the run, so the update needs a second
/// one. The next ones find nothing past the files, because only another write moves the journal, so
/// they take no run. The update lands. The checkpoint of another zone takes no run.
/// Break: a checkpoint waits for the run.
#[test]
fn an_update_lands_beside_checkpoints() {
    for is_own in [true, false] {
        let (fixture, keys, serial) = signed();
        let server = Rc::new(Updated::of(&fixture, &keys));
        add_room_zone(&server.run.manager);
        assert!(server.send("a1", 9).is_ok());
        let runs = Rc::new(Cell::new(0));
        let (own, count) = (Rc::clone(&server), Rc::clone(&runs));
        turns::set_budget(Some(TurnBudget::of_records(0)));
        turns::before_each_run(move |manager| {
            count.set(count.get() + 1);
            let before = own.seen_now();
            for (last, name) in ["x", "y"].into_iter().enumerate() {
                let name = format!("{name}{}", count.get());
                let done = match is_own {
                    true => keyed(manager, &name).map(|done| done.checkpointed),
                    false => {
                        let other =
                            other_command(&name, u8::try_from(count.get() * 2 + last).unwrap());
                        let at = UnixSeconds::new(NOW + 70);
                        manager.zones().submit_update(other, at).unwrap();
                        let zone = ZoneId::new("other-test").unwrap();
                        manager.zones().checkpoint(&zone, by(), at)
                    }
                };
                let is_first = count.get() == 1 && name == "x1";
                assert_eq!(is_made(&done), is_first || !is_own, "{name}: {done:?}");
            }
            assert_eq!(own.seen_now(), before);
        });
        let hooked = Hooked;
        let done = server.send("b", 9);
        drop(hooked);
        assert!(
            matches!(done, Ok(UpdateDone::Applied)),
            "{is_own}: {done:?}"
        );
        assert_eq!(runs.get(), 1 + usize::from(is_own), "{is_own}");
        assert_eq!(server.run.serves(), Ok(serial + 2), "{is_own}");
        assert_eq!(frames(&fixture), 3, "{is_own}");
        assert!(!server.shares.is_in_doubt(), "{is_own}");
    }
}

impl Updated {
    /// What the clients get now.
    fn seen_now(&self) -> (Vec<Vec<u8>>, u32) {
        let zone = self.run.zone();
        (zone.transferable(), zone.soa().serial.value())
    }
}

/// The journal of a signed zone loses the frames that no kept revision needs, and a start after it
/// serves the version of the row, though no frame names it any more. The prune does not take a journal
/// whose end nobody knows, also where that write came during the copy.
/// Breaks: the prune leaves each signed zone alone. It does not ask for the open write.
#[test]
fn the_prune_takes_the_journal_of_a_signed_zone() {
    for case in ["quiet", "open", "opens", "no row", "no row in the copy"] {
        let (fixture, keys, serial) = signed();
        let server = Arc::new(Updated::of(&fixture, &keys));
        let manager = &server.run.manager;
        state::prune_lock::PruneLock::make(&fixture.root()).unwrap();
        for name in ["a1", "a2"] {
            assert!(server.send(name, 9).is_ok());
        }
        assert!(is_made(&keyed(manager, "c")));
        for turn in 0..11 {
            let file = Payload::CreateFile {
                path: std::path::PathBuf::from(format!("notes/n{turn}.md")),
                content: "x".into(),
            };
            generation(manager, &format!("n{turn}"), file, NOW + 80 + turn);
        }
        let before = server.seen(&fixture);
        let earlier = frames(&fixture);
        assert_eq!(earlier, 3);
        let opens = |server: &Updated| {
            FAIL_NEXT_SYNC.set(true);
            RETRACT_FAILS_AT.set(Some(0));
            assert!(is_not_known(&server.send("b", 9)));
            RETRACT_FAILS_AT.set(Some(0));
        };
        // The write stops before its row, so only the state of the zone says that it is open.
        let stops = |server: &Updated| {
            STOP_AFTER.set(Some(Step::Open));
            catch_unwind(AssertUnwindSafe(|| server.send("b", 9))).unwrap_err();
        };
        match case {
            "open" => opens(&server),
            "no row" => stops(&server),
            "no row in the copy" => {
                let own = Arc::clone(&server);
                AFTER_COPY.set(Some(Box::new(move |_| stops(&own))));
            }
            "opens" => {
                let own = Arc::clone(&server);
                AFTER_COPY.set(Some(Box::new(move |_| opens(&own))));
            }
            _ => {}
        }
        await_prune_lock(manager);
        DUE_AT_ONE.set(true);
        let ran = manager.zones().run_one_due_prune(Instant::now(), false);
        DUE_AT_ONE.set(false);
        RETRACT_FAILS_AT.set(None);
        let ran = ran.map(|(_, done)| done.unwrap());
        match case {
            "quiet" => {
                assert!(matches!(ran, Some(Pruned::Done { base: 3, .. })), "{ran:?}");
                assert_eq!(frames(&fixture), 0);
            }
            "open" | "no row" => assert_eq!(ran, None),
            _ => {
                assert_eq!(ran, Some(Pruned::Changed), "{case}");
                assert!(frames(&fixture) >= earlier, "{case}");
            }
        }
        server.settle();
        assert_eq!(server.is_unsettled(), None, "{case}");
        assert_eq!(server.seen(&fixture), before, "{case}");
        let server = Arc::into_inner(server).unwrap();
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.seen(&fixture), before, "{case}");
        assert!(server.send("e", 9).is_ok(), "{case}");
        assert_eq!(server.run.serves(), Ok(serial + 3), "{case}");
    }
}

/// A checkpoint by hand and one by the timer give a secondary the same differences as before, and
/// each of them stays the same one in memory. A frozen zone takes no checkpoint, and its version
/// stays.
/// Break: the publication of a checkpoint starts the list again.
#[test]
fn a_checkpoint_keeps_the_differences_and_a_freeze() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let manager = &server.run.manager;
    let differences = || {
        let zones = server.run.live.snapshot().zones.clone();
        let zone = zones.operator_zone(&id()).unwrap();
        let list = zones.differences(zone).unwrap();
        list.iter().map(Arc::as_ptr).collect::<Vec<_>>()
    };
    for name in ["b1", "b2", "b3"] {
        assert!(server.send(name, 9).is_ok());
        let before = differences();
        // A small zone keeps the last one alone.
        assert!(!before.is_empty(), "{name}");
        let made = match name {
            "b1" => keyed(manager, "c").map(|done| done.checkpointed),
            _ => {
                manager.note_due(&id(), server.head_place(), Instant::now());
                server.is_due_at_one();
                tick(manager, 1).unwrap()
            }
        };
        assert!(is_made(&made), "{name}: {made:?}");
        assert_eq!(differences(), before, "{name}");
    }
    assert!(server.send("b4", 9).is_ok());
    let place = server.head_place();
    super::freezes::freeze(manager, "f").unwrap();
    let before = server.seen(&fixture);
    manager.note_due(&id(), place, Instant::now());
    let refused = keyed(manager, "c5").unwrap_err();
    assert!(matches!(refused, CommandError::Frozen(_)), "{refused:?}");
    assert!(tick(manager, 1).is_none());
    assert_eq!(server.seen(&fixture), before);
    assert_eq!(server.run.serves(), Ok(serial + 4));
}
