//! A write that is too large for the lock: what goes on beside its run, and who still hears its end.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Instant;

use super::super::checkpoints::{is_made, keyed, tick};
use super::*;
use crate::command::ConfigManager;
use crate::command::signing::admission::{Asker, Until};
use crate::command::signing::run::TurnBudget;
use crate::command::signing::turn::hooks;
use zone::sign::RunRoom;

/// The hooks of a test, which go with it.
struct Hooked;

impl Drop for Hooked {
    fn drop(&mut self) {
        hooks::clear();
    }
}

/// Have each version made with no lock, and count the runs. `f` gets the number of each run, from one.
fn outside(mut f: impl FnMut(&ConfigManager, usize) + 'static) -> (Hooked, Rc<Cell<usize>>) {
    hooks::set_budget(Some(TurnBudget::of_records(0)));
    let runs = Rc::new(Cell::new(0));
    let own = Rc::clone(&runs);
    hooks::before_each_run(move |manager| {
        own.set(own.get() + 1);
        f(manager, own.get());
    });
    (Hooked, runs)
}

/// Each writer of a signed zone, the client of an update first.
const ALL: [Option<Writer>; 4] = [None, Some(Records), Some(Acme), Some(Expiry)];

/// A server for `writer`, which the hooks of a run can use too.
fn ready(writer: Option<Writer>) -> (Fixture, Vec<u8>, Rc<Updated>, u32) {
    let (fixture, keys, server, serial) = writer.unwrap_or(Records).ready();
    (fixture, keys, Rc::new(server), serial)
}

impl Updated {
    fn writes(&self, writer: Option<Writer>) -> Heard {
        let Some(writer) = writer else {
            return match self.send("b", 9) {
                Ok(_) => Heard::In(None),
                Err(UpdateFailed::NotKnown { .. }) => Heard::Unknown,
                Err(error) => Heard::Later(error.to_string()),
            };
        };
        self.write(writer, "k1")
    }

    fn took_of(&self, writer: Option<Writer>) -> bool {
        writer.map_or_else(|| self.has("b"), |writer| self.took(writer))
    }

    /// The commands of `writer` in the ledger.
    fn rows_of(&self, writer: Option<Writer>) -> usize {
        writer.map_or_else(
            || usize::from(self.is_recorded("b")),
            |writer| self.ends(writer).len(),
        )
    }

    fn is_recorded(&self, name: &str) -> bool {
        let id = CommandId::new(name).unwrap();
        self.run.manager.control.get(&id).unwrap().is_some()
    }

    fn freezes(&self, name: &str) -> Result<crate::command::Freeze, CommandError> {
        let by = (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        );
        let (name, at) = (CommandId::new(name).unwrap(), UnixSeconds::new(NOW + 75));
        self.run.manager.zones().freeze_keyed(&id(), name, by, at)
    }

    fn sends(
        &self,
        name: &str,
        deadline: Instant,
        commits: &dyn Fn() -> Option<DoubtShare>,
    ) -> Done {
        let client = Client {
            wanted: &|| Instant::now() < deadline,
            commits,
            deadline: Some(deadline),
        };
        let at = UnixSeconds::new(NOW + 70);
        let zones = self.run.manager.zones();
        zones.submit_update_while(update(name, add(name, 9)), at, client, &|| at)
    }
}

/// Each writer lands with one run. During the run the ledger has nothing of it, an update of a zone
/// that is not signed is answered, and only a client of the zone itself has its zone in doubt. A
/// restart serves the version with no renewal, so its header names the frame that landed.
/// Breaks: the row comes before the version. A turn that asks for the run ends the command.
#[test]
fn each_writer_lands_after_a_run() {
    for writer in ALL {
        let (fixture, keys, server, serial) = ready(writer);
        add_room_zone(&server.run.manager);
        let earlier = frames(&fixture);
        let own = Rc::clone(&server);
        let (hooked, runs) = outside(move |manager, _| {
            assert_eq!(own.rows_of(writer), 0, "{writer:?}");
            assert_eq!(own.shares.is_in_doubt(), writer.is_none(), "{writer:?}");
            let at = UnixSeconds::new(NOW + 70);
            let other = manager.zones().submit_update(other_command("o", 9), at);
            assert!(matches!(other, Ok(UpdateDone::Applied)), "{other:?}");
        });
        let heard = server.writes(writer);
        assert!(matches!(heard, Heard::In(_)), "{writer:?}: {heard:?}");
        assert_eq!(runs.get(), 1, "{writer:?}");
        assert!(server.took_of(writer), "{writer:?}");
        assert_eq!(server.rows_of(writer), 1, "{writer:?}");
        assert_eq!(server.run.serves(), Ok(serial + 1), "{writer:?}");
        assert_eq!(frames(&fixture), earlier + 1, "{writer:?}");
        assert!(!server.shares.is_in_doubt(), "{writer:?}");
        drop(hooked);
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.run.serves(), Ok(serial + 1), "{writer:?}");
        assert!(server.took_of(writer), "{writer:?}");
        let renewed = server.run.renew(T0);
        assert!(matches!(renewed, Renewed::Same), "{writer:?}: {renewed:?}");
    }
}

/// A zone counts its serial by the time, and the time moves in the run. The run fits all the same,
/// because the write keeps the time of its first turn.
/// Break: each turn reads the time.
#[test]
fn a_write_keeps_its_time_over_a_run() {
    for writer in [None, Some(Records)] {
        let (_fixture, _keys, server, _) = ready(writer);
        let config = "[zones]\nserial = \"unixtime\"\n";
        let edit = crate::command::tests::command("time", replace("server.toml", config));
        server
            .run
            .manager
            .submit(edit, UnixSeconds::new(NOW + 60))
            .unwrap();
        let time = Cell::new(1_900_000_000);
        let reads = || UnixSeconds::new(time.replace(time.get() + 1));
        let (_hooked, runs) = outside(|_, _| {});
        let zones = server.run.manager.zones();
        let at = UnixSeconds::new(NOW + 70);
        match writer {
            None => {
                let done = zones.submit_update_while(
                    update("b", add("b", 9)),
                    at,
                    Client::OF_THE_SERVER,
                    &reads,
                );
                assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
            }
            Some(_) => {
                let sent = submission_of(id().as_str(), "k1", None, "op", adds(1));
                let done = zones.submit_record_change(&sent, &|| at, &|| true, &reads);
                let RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) = &done
                else {
                    panic!("{done:?}");
                };
                assert_eq!(stored.status, 200);
            }
        }
        assert_eq!(runs.get(), 1, "{writer:?}");
        let source = server.run.zone().soa().serial.value();
        assert_eq!(source, 1_900_000_000, "{writer:?}");
    }
}

/// A freeze that comes while a write of the zone has a run is busy, with no row, and the write lands.
/// The next freeze goes through. A run that panics leaves nothing that keeps a freeze out.
/// Breaks: the last turn of a freeze does not look at the runs. The first one refuses a zone in doubt
/// for good. The zone stays in the list after a panic.
#[test]
fn a_freeze_beside_a_run_is_busy() {
    for writer in ALL {
        for stops in [false, true] {
            let says = (writer, stops);
            let (_fixture, _keys, server, serial) = ready(writer);
            let own = Rc::clone(&server);
            let (hooked, _) = outside(move |_, _| {
                let frozen = own.freezes("f1");
                assert!(matches!(frozen, Err(CommandError::Busy)), "{frozen:?}");
                assert!(!own.is_recorded("f1"));
                assert!(!stops, "a stop in the run, for a test");
            });
            let heard = catch_unwind(AssertUnwindSafe(|| server.writes(writer)));
            drop(hooked);
            match (stops, heard) {
                (false, Ok(heard)) => {
                    assert!(matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
                }
                // A change of records says that it stopped inside the server.
                (true, heard) => assert!(heard.is_err() || writer == Some(Records), "{says:?}"),
                (false, Err(_)) => panic!("{says:?}"),
            }
            assert_eq!(server.took_of(writer), !stops, "{says:?}");
            let landed = u32::from(!stops);
            assert_eq!(server.run.serves(), Ok(serial + landed), "{says:?}");
            assert!(!server.shares.is_in_doubt(), "{says:?}");
            let frozen = server.freezes("f2");
            let is_made = matches!(frozen, Ok(crate::command::Freeze::Made(_)));
            assert!(is_made, "{says:?}: {frozen:?}");
        }
    }
}

/// An update loses each of its runs, and a freeze comes right after the last one, before the update has its
/// answer. The freeze is busy, and it does not say that the ledger lost an end.
/// Break: the place in the list ends with the runs.
#[test]
fn a_freeze_right_after_the_last_run_is_busy() {
    let (_fixture, _keys, server, _) = ready(None);
    let own = Rc::clone(&server);
    let (_hooked, runs) = outside(move |_, run| own.updates(&format!("n{run}")));
    let own = Rc::clone(&server);
    let looks = Rc::new(Cell::new(0));
    let looked = Rc::clone(&looks);
    hooks::after_the_turns(move |_| {
        // So does each update of the hook above.
        if own.shares.is_in_doubt() {
            let frozen = own.freezes("f1");
            assert!(matches!(frozen, Err(CommandError::Busy)), "{frozen:?}");
            looked.set(looked.get() + 1);
        }
    });
    let heard = server.writes(None);
    assert!(matches!(heard, Heard::Later(_)), "{heard:?}");
    assert_eq!(runs.get(), 3);
    assert!(looks.get() > 0, "no freeze came");
    assert!(!server.is_recorded("f1") && !server.shares.is_in_doubt());
}

/// The first update of a zone waits for signatures, and it gets no ticket before its deadline. An empty
/// journal stays, and nothing of the update. The next one takes that journal, after a restart too.
/// Break: the update that gets no ticket has a row.
#[test]
fn a_first_update_with_no_run_leaves_an_empty_journal() {
    for restarts in [false, true] {
        let (fixture, keys) = (Fixture::with_no_journal(), key_octets(1));
        let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
        let mut server = Updated::of(&fixture, &keys);
        let journal = fixture.root().join("zones/example-test/updates.jnl");
        assert!(!journal.exists());
        let (hooked, runs) = outside(|_, _| {});
        let none = RunRoom { keeps: 0, works: 0 };
        let admission = &server.run.manager.admission;
        let ticket = || admission.pass(Asker::Update, None, none, Until::default());
        let tickets: Vec<_> = (0..4).map(|_| ticket().unwrap()).collect();
        let soon = Instant::now() + Duration::from_millis(50);
        let done = server.sends("b", soon, &|| panic!("it commits with no run"));
        assert!(matches!(done, Err(UpdateFailed::Abandoned)), "{done:?}");
        drop(tickets);
        assert_eq!((runs.get(), frames(&fixture)), (0, 0));
        assert!(!server.is_recorded("b") && !server.shares.is_in_doubt());
        let made = std::fs::read(&journal).unwrap();
        if restarts {
            drop(server);
            server = Updated::of(&fixture, &keys);
            assert_eq!(server.is_unsettled(), None);
            assert_eq!(server.run.serves(), Ok(serial));
        }
        let done = server.send("b", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        assert_eq!(server.run.serves(), Ok(serial + 1));
        let now = std::fs::read(&journal).unwrap();
        assert!(now.starts_with(&made), "another journal");
        let read = zone::journal::outline(&now).unwrap();
        let sequences: Vec<_> = read.frames.iter().map(|frame| frame.sequence).collect();
        assert_eq!(sequences, [1], "{restarts}");
        drop(hooked);
    }
}

/// An update of a signed zone goes into a lane of its own, and no other one does.
/// Break: a signed zone is one that is not.
#[test]
fn an_update_of_a_signed_zone_waits_for_signatures() {
    let (_fixture, _keys, server, _) = ready(None);
    add_room_zone(&server.run.manager);
    let signs = |name: &str| {
        let id = ZoneId::new(name).unwrap();
        server.run.manager.zones().signs_updates(&id)
    };
    assert!(signs("example-test"));
    assert!(!signs("other-test") && !signs("no-test"));
}

/// The client of an update stops to wait. Before the run, nothing of the update is written and no run
/// is made. In the run it is too late to take the update back, so it lands, and a repeat hears NOERROR.
/// Breaks: the run begins though the client heard an answer. A deadline ends an update that committed.
/// Its client is asked again after the commit. An update takes a ticket as a command does.
#[test]
fn an_update_lands_where_its_client_leaves_in_the_run() {
    let (fixture, _keys, server, serial) = ready(None);
    let earlier = frames(&fixture);
    let soon = || Instant::now() + Duration::from_millis(50);
    let (_hooked, runs) = outside(|_, _| std::thread::sleep(Duration::from_millis(80)));

    // The query path takes no commit any more.
    let done = server.sends("b", Instant::now() + Duration::from_secs(60), &|| None);
    assert!(matches!(done, Err(UpdateFailed::Abandoned)), "{done:?}");
    // No ticket is free before its deadline.
    let none = RunRoom { keeps: 0, works: 0 };
    let admission = &server.run.manager.admission;
    let ticket = || admission.pass(Asker::Update, None, none, Until::default());
    let tickets: Vec<_> = (0..4).map(|_| ticket().unwrap()).collect();
    let done = server.sends("b", soon(), &|| panic!("it commits with no run"));
    assert!(matches!(done, Err(UpdateFailed::Abandoned)), "{done:?}");
    drop(tickets);
    assert_eq!(runs.get(), 0);
    assert!(!server.is_recorded("b") && !server.shares.is_in_doubt());
    assert_eq!(frames(&fixture), earlier);

    let deadline = soon();
    let done = server.sends("b", deadline, &|| Some(server.shares.one()));
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert!(Instant::now() > deadline);
    assert_eq!((runs.get(), frames(&fixture)), (1, earlier + 1));
    assert_eq!(server.run.serves(), Ok(serial + 1));
    let again = server.send_update("again", add("b", 9), &|| Some(server.shares.one()));
    assert!(matches!(again, Ok(UpdateDone::Unchanged)), "{again:?}");
}

/// A copy of an update that is in its run waits for the place, and its deadline comes first. It writes
/// nothing. The first one lands, and a third copy hears NOERROR.
/// Break: the wait for the place has no end.
#[test]
fn a_copy_beside_the_run_of_an_update_writes_nothing() {
    let (fixture, _keys, server, _) = writer_of_threads();
    let earlier = frames(&fixture);
    let own = Arc::clone(&server);
    let (_hooked, runs) = outside(move |_, _| {
        let other = Arc::clone(&own);
        let copy = std::thread::spawn(move || {
            // Both switches are of one thread.
            let _open = settings::open_signing_for_tests();
            hooks::set_budget(Some(TurnBudget::of_records(0)));
            let client = Client {
                deadline: Some(Instant::now() + Duration::from_millis(50)),
                ..Client::OF_THE_SERVER
            };
            let at = UnixSeconds::new(NOW + 70);
            let zones = other.run.manager.zones();
            let done = zones.submit_update_while(update("copy", add("b", 9)), at, client, &|| at);
            assert!(matches!(done, Err(UpdateFailed::Abandoned)), "{done:?}");
        });
        copy.join().unwrap();
    });
    let done = server.send("b", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert_eq!((runs.get(), frames(&fixture)), (1, earlier + 1));
    assert!(!server.is_recorded("copy"));
    let third = server.send_update("third", add("b", 9), &|| Some(server.shares.one()));
    assert!(matches!(third, Ok(UpdateDone::Unchanged)), "{third:?}");
}

/// [`ready`] for a client of an update, where another thread has a share too.
fn writer_of_threads() -> (Fixture, Vec<u8>, Arc<Updated>, u32) {
    let (fixture, keys, server, serial) = Records.ready();
    (fixture, keys, Arc::new(server), serial)
}

/// Another update of the zone lands in each run of a write, so no run fits. The write ends as busy, with
/// no row, and the same one lands later.
/// Break: one more run.
#[test]
fn a_write_whose_runs_never_fit_writes_nothing() {
    for writer in ALL {
        let (fixture, _keys, server, serial) = ready(writer);
        let earlier = frames(&fixture);
        let own = Rc::clone(&server);
        let (hooked, runs) = outside(move |_, run| own.updates(&format!("n{run}")));
        let heard = server.writes(writer);
        assert!(matches!(heard, Heard::Later(_)), "{writer:?}: {heard:?}");
        assert_eq!(runs.get(), 3, "{writer:?}");
        assert_eq!(server.rows_of(writer), 0, "{writer:?}");
        assert!(!server.took_of(writer), "{writer:?}");
        assert_eq!(frames(&fixture), earlier + 3, "{writer:?}");
        assert_eq!(server.run.serves(), Ok(serial + 3), "{writer:?}");
        assert!(!server.shares.is_in_doubt(), "{writer:?}");
        drop(hooked);
        let heard = server.writes(writer);
        assert!(matches!(heard, Heard::In(_)), "{writer:?}: {heard:?}");
    }
}

/// A checkpoint comes in the first run of each writer, by hand or by the timer, with an update of
/// before in the journal. The writer lands once with a second run, and a restart serves the same.
/// Break: a checkpoint takes the place of the zone in the list.
#[test]
fn each_writer_lands_beside_a_checkpoint() {
    for writer in ALL {
        for by_timer in [false, true] {
            let says = (writer, by_timer);
            let (fixture, keys, server, _) = ready(writer);
            server.is_due_at_one();
            server.updates("n");
            let (serial, earlier) = (server.run.serves().unwrap(), frames(&fixture));
            let own = Rc::clone(&server);
            let (hooked, runs) = outside(move |manager, run| {
                if run > 1 {
                    return;
                }
                let made = match by_timer {
                    true => tick(manager, 1).unwrap(),
                    false => keyed(manager, "c").map(|done| done.checkpointed),
                };
                assert!(is_made(&made), "{says:?}: {made:?}");
                assert_eq!(own.run.serves(), Ok(serial), "{says:?}");
            });
            let heard = server.writes(writer);
            drop(hooked);
            assert!(matches!(heard, Heard::In(_)), "{says:?}: {heard:?}");
            assert_eq!(runs.get(), 2, "{says:?}");
            assert_eq!(frames(&fixture), earlier + 1, "{says:?}");
            assert!(server.took_of(writer) && server.has("n"), "{says:?}");
            drop(server);
            let server = Updated::of(&fixture, &keys);
            assert_eq!(server.run.serves(), Ok(serial + 1), "{says:?}");
            assert!(server.took_of(writer) && server.has("n"), "{says:?}");
        }
    }
}
