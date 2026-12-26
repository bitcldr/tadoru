//! An update of a signed zone, from its client to what a start finds after it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicBool;

use zone_store::journal::{FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, KEEP_NEXT_TAIL, TEAR_NEXT_APPEND};

use super::*;
use crate::command::journal::updates::tests::{add, command as update};
use crate::command::journal::updates::{UpdateDone, UpdateFailed};
use crate::command::signing::write::hooks::{STOP_AFTER, Step};
use crate::command::tests::replace;
use crate::command::{Client, DoubtShare, UpdatesWaiting};

/// The shares in the doubt of the one zone of these tests.
#[derive(Clone, Default)]
struct Shares(Arc<std::sync::Mutex<std::sync::Weak<()>>>);

impl Shares {
    fn one(&self) -> DoubtShare {
        let mut held = self.0.lock().unwrap();
        let share = held.upgrade().unwrap_or_default();
        *held = Arc::downgrade(&share);
        Box::new(share)
    }

    fn is_in_doubt(&self) -> bool {
        self.0.lock().unwrap().strong_count() > 0
    }
}

impl UpdatesWaiting for Shares {
    fn waiting(&self, _: &ZoneId) -> usize {
        0
    }

    fn longest(&self, _: &ZoneId) -> Duration {
        Duration::ZERO
    }

    fn close(&self, _: &ZoneId) {}

    fn open(&self, _: &ZoneId) {}

    fn doubt(&self, zone: &ZoneId) -> DoubtShare {
        assert_eq!(*zone, id());
        self.one()
    }

    fn in_doubt(&self, _: &ZoneId) -> bool {
        self.is_in_doubt()
    }
}

/// A server whose signed zone takes updates.
struct Updated {
    run: Run,
    shares: Shares,
    _clock: tempfile::TempDir,
}

type Done = Result<UpdateDone, UpdateFailed>;

impl Updated {
    fn of(fixture: &Fixture, keys: &[u8]) -> Self {
        Self::by(fixture, keys, T0, Clock::Synchronized)
    }

    fn by(fixture: &Fixture, keys: &[u8], wall: u64, gate: Clock) -> Self {
        Self::start(fixture, keys, clock_with(wall, gate), |_| {})
    }

    /// [`Updated::of`], where `first` runs before the start reads anything.
    fn with(fixture: &Fixture, keys: &[u8], first: impl FnOnce(&ConfigManager)) -> Self {
        Self::start(fixture, keys, clock_with(T0, Clock::Synchronized), first)
    }

    fn start(
        fixture: &Fixture,
        keys: &[u8],
        (dir, clock): (tempfile::TempDir, zone_store::zone_clock::SharedClock),
        first: impl FnOnce(&ConfigManager),
    ) -> Self {
        let shares = Shares::default();
        let (manager, live) = fixture
            .start_with(|manager| {
                first(&manager);
                manager.with_updates_waiting(Box::new(shares.clone()))
            })
            .unwrap();
        let files = Keys::default().loading(&id(), keys.to_vec());
        let run = Run {
            manager: files.given(manager),
            live,
        };
        run.manager.zones().sign_by(Arc::new(clock));
        Self {
            run,
            shares,
            _clock: dir,
        }
    }

    fn send(&self, name: &str, last: u8) -> Done {
        self.send_by(name, last, &|| Some(self.shares.one()))
    }

    fn send_by(&self, name: &str, last: u8, commits: &dyn Fn() -> Option<DoubtShare>) -> Done {
        let client = Client {
            wanted: &|| true,
            commits,
        };
        let at = UnixSeconds::new(NOW + 70);
        let zones = self.run.manager.zones();
        zones.submit_update_while(update(name, add(name, last)), at, client, &|| at)
    }

    /// Whether the zone that serves has the record of the update `name`.
    fn has(&self, name: &str) -> bool {
        has(&self.run.zone(), name)
    }

    fn state(&self, name: &str) -> CommandState {
        state_of(&self.run.manager, &CommandId::new(name).unwrap())
    }
}

fn has(zone: &Zone, name: &str) -> bool {
    let owner = dns_proto::Name::from_text(&format!("{name}.{APEX}")).unwrap();
    zone.holds().any(|record| record.name == owner)
}

fn is_not_known(done: &Done) -> bool {
    matches!(done, Err(UpdateFailed::NotKnown { .. }))
}

/// A fixture whose zone serves its first version, with its key and the serial of that version.
fn signed() -> (Fixture, Vec<u8>, u32) {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
    (fixture, keys, serial)
}

/// An update serves with its signatures when its client hears NOERROR. The serial of the records and
/// the serial of the versions each move by their own count. The next renewal finds nothing to do, and
/// a restart serves the same version.
/// Breaks: the version is not published. The row does not move. The renewal does not know the frame.
/// The zone stays one whose file is lost.
#[test]
fn an_update_serves_signed_when_its_client_hears_it() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let source = server.run.zone().soa().serial;
    for (step, name) in (1..).zip(["b", "c"]) {
        // The new version has its file, so the zone is no longer one whose file is lost.
        server.run.manager.renewal_marks.lose(&id());
        let done = server.send(name, 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        assert!(!server.shares.is_in_doubt());
        assert!(server.run.manager.renewal_marks.lost().is_empty());
        assert_eq!(server.run.serves(), Ok(serial + step));
        assert_eq!(fixture.serial(), serial + step);
        assert_eq!(fixture.files(), (true, false));
        let zone = server.run.zone();
        assert!(has(&zone, name));
        assert_eq!(zone.soa().serial, source.plus(step));
        assert_eq!(server.state(name), CommandState::Activated);
    }
    // A repeat of a record that is there changes nothing.
    let (octets, row) = (fixture.octets(), fixture.row());
    let same = server.run.manager.zones().submit_update_while(
        update("again", add("c", 9)),
        UnixSeconds::new(NOW + 71),
        Client::OF_THE_SERVER,
        &|| UnixSeconds::new(NOW + 71),
    );
    assert!(matches!(same, Ok(UpdateDone::Unchanged)), "{same:?}");
    let renewed = server.run.renew(T0);
    assert!(matches!(renewed, Renewed::Same), "{renewed:?}");
    assert!(fixture.octets() == octets);
    assert_eq!(fixture.row(), row);
    let digest = server.run.zone().source_digest();
    drop(server);

    let server = Updated::of(&fixture, &keys);
    assert_eq!(server.run.serves(), Ok(serial + 2));
    assert_eq!(server.run.zone().source_digest(), digest);
    assert!(!server.shares.is_in_doubt());
    let done = server.send("d", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert_eq!(server.run.serves(), Ok(serial + 3));
}

/// A stop at each step. Up to the frame, a restart gives the zone without the update. From the frame
/// on it gives the zone with it, once it is signed. In the process that goes on, no later update hears
/// SERVFAIL while the result is not known.
/// Breaks: the entry comes after the frame. An update after it goes on. The doubt ends with the panic.
#[test]
fn a_stop_at_each_step_of_an_update_is_settled_by_the_next_start() {
    for step in [Step::Version, Step::Frame, Step::Row, Step::Served] {
        for goes_on in [true, false] {
            let (fixture, keys, serial) = signed();
            let server = Updated::of(&fixture, &keys);
            STOP_AFTER.set(Some(step));
            let stopped = catch_unwind(AssertUnwindSafe(|| server.send("b", 9)));
            assert!(stopped.is_err(), "{step:?}");
            let has_frame = step != Step::Version;
            if goes_on {
                assert_eq!(server.shares.is_in_doubt(), has_frame, "{step:?}");
                let next = server.send("c", 9);
                match has_frame {
                    true => assert!(is_not_known(&next), "{step:?}: {next:?}"),
                    false => assert!(matches!(next, Ok(UpdateDone::Applied)), "{next:?}"),
                }
            }
            drop(server);

            let server = Updated::of(&fixture, &keys);
            let renewed = server.run.renew(T0);
            assert!(
                matches!(renewed, Renewed::Same | Renewed::Moved { .. }),
                "{step:?}: {renewed:?}"
            );
            assert_eq!(server.has("b"), has_frame, "{step:?}");
            assert_eq!(server.has("c"), !has_frame && goes_on, "{step:?}");
            let state = match has_frame {
                true => CommandState::Activated,
                false => CommandState::Failed,
            };
            assert_eq!(server.state("b"), state, "{step:?}");
            assert!(!server.shares.is_in_doubt(), "{step:?}");
            assert_eq!(fixture.files(), (true, false), "{step:?}");
            assert_eq!(server.run.serves(), Ok(fixture.serial()), "{step:?}");
            assert!(fixture.serial() >= serial, "{step:?}");
            let done = server.send("d", 9);
            assert!(
                matches!(done, Ok(UpdateDone::Applied)),
                "{step:?}: {done:?}"
            );
        }
    }
}

/// An append that failed says nothing of the disk: the client gets no answer, the zone serves what it
/// served, and no update and no renewal goes on until a restart. The restart asks the journal.
/// Breaks: a failed append hears SERVFAIL. A cut hides the frame. A renewal or a save goes on.
#[test]
fn an_append_that_failed_is_settled_by_the_next_start() {
    for (case, is_there) in [("write", false), ("torn", false), ("sync", true)] {
        let (fixture, keys, serial) = signed();
        let server = Updated::of(&fixture, &keys);
        match case {
            "write" => FAIL_NEXT_APPEND.set(true),
            "torn" => {
                TEAR_NEXT_APPEND.set(true);
                KEEP_NEXT_TAIL.set(true);
            }
            _ => FAIL_NEXT_SYNC.set(true),
        }
        let done = server.send("b", 9);
        KEEP_NEXT_TAIL.set(false);
        assert!(is_not_known(&done), "{case}: {done:?}");
        assert_eq!(server.run.serves(), Ok(serial), "{case}");
        assert!(is_not_known(&server.send("c", 9)), "{case}");
        let renewed = server.run.renew(T0 + 20 * DAY);
        assert!(matches!(renewed, Renewed::Waits(_)), "{case}: {renewed:?}");
        assert_eq!(server.state("b"), CommandState::Received, "{case}");
        // A generation would read the journal of the zone.
        let note = crate::command::tests::command("note", replace("server.toml", "# a note\n"));
        let saved = (server.run.manager).submit(note, UnixSeconds::new(NOW + 80));
        assert!(saved.is_err(), "{case}: {saved:?}");
        drop(server);

        let server = Updated::of(&fixture, &keys);
        server.run.renew(T0);
        assert_eq!(server.has("b"), is_there, "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
        let done = server.send("d", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{case}: {done:?}");
        assert!(server.run.serves().unwrap() > serial, "{case}");
    }
}

/// A row that failed after the frame leaves the update with no known end, whether it landed or not.
/// Breaks: the zone serves the version. The update hears SERVFAIL.
#[test]
fn a_row_that_failed_after_the_frame_waits_for_a_start() {
    for landed in [true, false] {
        let (fixture, keys, serial) = signed();
        let server = Updated::of(&fixture, &keys);
        server.run.store(|store| match landed {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        });
        let done = server.send("b", 9);
        assert!(is_not_known(&done), "{landed}: {done:?}");
        assert_eq!(server.run.serves(), Ok(serial), "{landed}");
        assert!(is_not_known(&server.send("c", 9)), "{landed}");
        drop(server);

        let server = Updated::of(&fixture, &keys);
        server.run.renew(T0);
        assert!(server.has("b"), "{landed}");
        assert_eq!(server.run.serves(), Ok(serial + 1), "{landed}");
        assert_eq!(server.state("b"), CommandState::Activated, "{landed}");
    }
}

/// A ledger that does not take the end of a served update leaves it with no answer. The next update
/// ends it first, by its frame.
/// Breaks: the client hears NOERROR. Nothing ends the command.
#[test]
fn a_ledger_that_failed_after_the_update_is_asked_again() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let ledger = |sql: &str| {
        let ledger = server.run.manager.control.lock_for_tests();
        ledger.execute_batch(sql).unwrap();
    };
    ledger(
        "CREATE TEMP TRIGGER stops BEFORE UPDATE OF state ON commands \
         BEGIN SELECT RAISE(ABORT, 'a ledger that fails for a test'); END;",
    );
    let done = server.send("b", 9);
    assert!(is_not_known(&done), "{done:?}");
    assert_eq!(server.run.serves(), Ok(serial + 1));
    assert!(server.shares.is_in_doubt());
    ledger("DROP TRIGGER stops");
    let done = server.send("c", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert_eq!(server.state("b"), CommandState::Activated);
    assert!(!server.shares.is_in_doubt());
}

/// Each refusal writes nothing, and it is SERVFAIL only where nothing took effect.
/// Breaks: the clock is not asked. The room is not asked. A client that left does not stop the write.
#[test]
fn an_update_that_is_refused_writes_nothing() {
    let (fixture, keys, serial) = signed();
    let (octets, row) = (fixture.octets(), fixture.row());
    let journal = fixture.root().join("zones/example-test/updates.jnl");
    let frames = std::fs::read(&journal).unwrap();
    for case in ["clock", "back", "room", "client", "key"] {
        let server = match case {
            "clock" => Updated::by(&fixture, &keys, T0, Clock::Wrong),
            "back" => Updated::by(&fixture, &keys, T0 - 20 * DAY, Clock::Unconfirmed),
            "key" => Updated::of(&fixture, &key_octets(2)),
            _ => Updated::of(&fixture, &keys),
        };
        if case == "room" {
            let served = server.run.zone().served_count();
            let reserve = server.run.live.record_reserve();
            reserve.set(zone::MAX_SET_RECORDS - served + 1);
        }
        let done = match case {
            "client" => server.send_by(case, 9, &|| None),
            _ => server.send(case, 9),
        };
        let code = done.as_ref().unwrap_err().rcode();
        let right = match case {
            "room" => dns_proto::Rcode::REFUSED,
            _ => dns_proto::Rcode::SERVFAIL,
        };
        assert_eq!(code, right, "{case}: {done:?}");
        assert!(!is_not_known(&done), "{case}: {done:?}");
        assert_eq!(server.state(case), CommandState::Failed, "{case}");
        assert_eq!(server.run.serves(), Ok(serial), "{case}");
        assert!(fixture.octets() == octets, "{case}");
        assert_eq!(fixture.row(), row, "{case}");
        assert!(std::fs::read(&journal).unwrap() == frames, "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
    }
}

/// Each other client while a result is not known: SERVFAIL would say that nothing took effect, so an
/// update that is turned away then hears nothing. What is wrong with the update itself goes out. With
/// no doubt each gets its own code.
/// Breaks: one way out goes past the look at the doubt. The look asks for the owners alone.
#[test]
fn an_update_that_is_turned_away_in_a_doubt_gets_no_answer() {
    for case in ["clock", "stop", "ledger", "again", "room", "gone"] {
        for is_in_doubt in [true, false] {
            let (fixture, keys, _) = signed();
            let gate = match case {
                "clock" => Clock::Wrong,
                _ => Clock::Synchronized,
            };
            let server = Updated::by(&fixture, &keys, T0, gate);
            let held = is_in_doubt.then(|| server.shares.one());
            let mut name = "b";
            match case {
                "stop" => server.run.manager.close(),
                "ledger" => {
                    let ledger = server.run.manager.control.lock_for_tests();
                    let stops = "CREATE TEMP TRIGGER stops BEFORE INSERT ON commands \
                                 BEGIN SELECT RAISE(ABORT, 'for a test'); END;";
                    ledger.execute_batch(stops).unwrap();
                }
                // A row that is still at `received`, which only a repeat of its id meets.
                "again" => {
                    name = "u1";
                    fixture.leave_received(&CommandId::new(name).unwrap());
                }
                "room" => {
                    let served = server.run.zone().served_count();
                    let reserve = server.run.live.record_reserve();
                    reserve.set(zone::MAX_SET_RECORDS - served + 1);
                }
                _ => {}
            }
            let done = match case {
                "again" => server.send_by(name, 1, &|| Some(server.shares.one())),
                "gone" => {
                    let client = Client {
                        wanted: &|| false,
                        ..Client::OF_THE_SERVER
                    };
                    let at = UnixSeconds::new(NOW + 70);
                    let zones = server.run.manager.zones();
                    zones.submit_update_while(update(name, add(name, 9)), at, client, &|| at)
                }
                _ => server.send(name, 9),
            };
            let says = (case, is_in_doubt);
            match case {
                "room" => {
                    let code = done.as_ref().unwrap_err().rcode();
                    assert_eq!(code, dns_proto::Rcode::REFUSED, "{says:?}: {done:?}");
                }
                "gone" => assert!(
                    matches!(done, Err(UpdateFailed::Abandoned)),
                    "{says:?}: {done:?}"
                ),
                _ => {
                    assert_eq!(is_not_known(&done), is_in_doubt, "{says:?}: {done:?}");
                    let code = done.unwrap_err().rcode();
                    assert_eq!(code, dns_proto::Rcode::SERVFAIL, "{says:?}");
                }
            }
            drop(held);
        }
    }
}

/// An update that wrote nothing after its commit says so, whoever else is in doubt.
/// Break: the doubt of another owner hides what is known of the update.
#[test]
fn an_update_that_wrote_nothing_hears_servfail_beside_another_doubt() {
    let (fixture, keys, serial) = signed();
    // The last look at the clock, right before the frame, refuses.
    let committed = Arc::new(AtomicBool::new(false));
    let back = Arc::clone(&committed);
    let clock = clock_that(Clock::Synchronized, T0, move |wall| {
        match back.load(Ordering::SeqCst) {
            true => wall - 600,
            false => wall,
        }
    });
    let server = Updated::start(&fixture, &keys, clock, |_| {});
    let _start = server.shares.one();
    let commits = || {
        committed.store(true, Ordering::SeqCst);
        Some(server.shares.one())
    };
    let client = Client {
        wanted: &|| true,
        commits: &commits,
    };
    let at = UnixSeconds::new(NOW + 70);
    let done = (server.run.manager.zones()).submit_update_while(
        update("b", add("b", 9)),
        at,
        client,
        &|| at,
    );
    assert!(matches!(done, Err(UpdateFailed::Failed { .. })), "{done:?}");
    assert_eq!(server.run.serves(), Ok(serial));
    assert_eq!(fixture.files(), (true, false));
}

/// A start that leaves an update with no result keeps the zone in doubt until the version that has it
/// serves.
/// Breaks: the start takes no share. The share stays after the end of the command.
#[test]
fn a_start_with_an_update_that_waits_is_in_doubt() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    STOP_AFTER.set(Some(Step::Frame));
    assert!(catch_unwind(AssertUnwindSafe(|| server.send("b", 9))).is_err());
    drop(server);
    // The start cannot take the prepared version, so the frame waits for the next one.
    std::fs::remove_file(fixture.path(Which::Next)).unwrap();
    let server = Updated::of(&fixture, &keys);
    assert_eq!(server.state("b"), CommandState::Received);
    assert!(server.shares.is_in_doubt());
    moved(&server.run.renew(T0));
    assert_eq!(server.state("b"), CommandState::Activated);
    assert!(!server.shares.is_in_doubt());
    assert!(server.has("b"));
}

/// The journal of the zone is gone. Where the files have each transaction that the ledger knows, they
/// are the source: the next version signs them, past the row, and the next update makes the journal
/// again. A freeze could stand in the journal, so an operator states first that none did, as for each
/// zone. A transaction that the files lack, or a command that waits, stops the zone.
/// Breaks: the start asks for the journal in each case. It asks for the lost transaction alone. The
/// serial of the version starts again.
#[test]
fn a_signed_zone_goes_on_from_its_files_where_its_journal_is_gone() {
    for case in ["nothing", "transaction", "command", "ledger"] {
        let (fixture, ()) = Fixture::left_by(|manager| {
            if case != "transaction" {
                let by = (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                );
                let at = UnixSeconds::new(NOW + 1);
                manager.zones().checkpoint(&id(), by, at).unwrap();
            }
        });
        let keys = key_octets(1);
        let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
        let source = fixture.zone.source_digest();
        std::fs::remove_file(fixture.root().join("zones/example-test/updates.jnl")).unwrap();
        if case == "command" {
            fixture.leave_received(&CommandId::new("u1").unwrap());
        }
        if case == "nothing" {
            let server = Updated::of(&fixture, &keys);
            assert_eq!(server.run.serves(), Err(String::from("freeze-uncertain")));
            drop(server);
            fixture.states_not_frozen();
        }
        let server = Updated::with(&fixture, &keys, |manager| {
            if case == "ledger" {
                let ledger = manager.control.lock_for_tests();
                let hides = "CREATE TEMP TABLE journal_links (unread)";
                ledger.execute_batch(hides).unwrap();
            }
        });
        if case != "nothing" {
            assert!(server.run.serves().is_err(), "{case}");
            let done = server.send("b", 9);
            assert!(done.is_err(), "{case}: {done:?}");
            assert_eq!(fixture.serial(), serial, "{case}");
            continue;
        }
        server.run.renew(T0);
        assert_eq!(server.run.serves(), Ok(fixture.serial()));
        assert!(fixture.serial() >= serial);
        assert_eq!(server.run.zone().source_digest(), source);
        let before = fixture.serial();
        let done = server.send("b", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        assert_eq!(server.run.serves(), Ok(before + 1));
        drop(server);
        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.run.serves(), Ok(before + 1));
        assert!(server.has("b"));
    }
}
