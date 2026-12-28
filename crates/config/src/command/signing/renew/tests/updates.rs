//! An update of a signed zone, from its client to what a start finds after it.

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicBool;

use zone_store::journal::{
    FAIL_NEXT_APPEND, FAIL_NEXT_SYNC, KEEP_NEXT_TAIL, RETRACT_FAILS_AT, TEAR_NEXT_APPEND,
};

use super::*;
use crate::command::journal::updates::tests::{
    OTHER, add, add_room_zone, command as update, command_other, other_command,
    update as update_of, update_in,
};
use crate::command::journal::updates::{UpdateDone, UpdateFailed};
use crate::command::signing::write::hooks::{STOP_AFTER, Step};
use crate::command::tests::replace;
use crate::command::witness::lists::DifferenceLists;
use crate::command::{Client, Command, DoubtShare, Payload, UpdatesWaiting, ZoneState};

mod beside_unproven;
mod checkpoints;
mod freezes;
mod serials;
mod walk;
mod writers;

/// The shares in the doubt of the one zone of these tests.
#[derive(Clone, Default)]
struct Shares(
    Arc<std::sync::Mutex<std::sync::Weak<()>>>,
    /// What runs first each time that the applier asks for the doubt.
    Arc<std::sync::Mutex<Option<Asks>>>,
);

type Asks = Box<dyn FnMut() + Send>;

impl Shares {
    fn one(&self) -> DoubtShare {
        let mut held = self.0.lock().unwrap();
        let share = held.upgrade().unwrap_or_default();
        *held = Arc::downgrade(&share);
        Box::new(share)
    }

    fn asks(&self, first: impl FnMut() + Send + 'static) {
        *self.1.lock().unwrap() = Some(Box::new(first));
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

    fn in_doubt(&self, zone: &ZoneId) -> bool {
        if let Some(first) = &mut *self.1.lock().unwrap() {
            first();
        }
        *zone == id() && self.is_in_doubt()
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

    /// [`Updated::of`], where `first` runs right before the start reads the journals.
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
            .start_and(
                |manager| {
                    manager
                        .with_updates_waiting(Box::new(shares.clone()))
                        .with_difference_lists(DifferenceLists::Kept)
                },
                first,
            )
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
        self.send_update(name, add(name, last), commits)
    }

    fn send_update(
        &self,
        name: &str,
        change: dns_proto::Update<'static>,
        commits: &dyn Fn() -> Option<DoubtShare>,
    ) -> Done {
        self.send_command(update(name, change), commits)
    }

    fn send_command(&self, sent: Command, commits: &dyn Fn() -> Option<DoubtShare>) -> Done {
        let client = Client {
            wanted: &|| true,
            commits,
            deadline: None,
        };
        let at = UnixSeconds::new(NOW + 70);
        let zones = self.run.manager.zones();
        zones.submit_update_while(sent, at, client, &|| at)
    }

    /// Whether the zone that serves has the record of the update `name`.
    fn has(&self, name: &str) -> bool {
        has(&self.run.zone(), name)
    }

    fn ledger(&self, sql: &str) {
        let ledger = self.run.manager.control.lock_for_tests();
        ledger.execute_batch(sql).unwrap();
    }

    /// The reason of the state `unsettled` of the zone, in what the server says of its zones.
    fn is_unsettled(&self) -> Option<String> {
        let manager = &self.run.manager;
        let states = manager.zones().zone_states(&self.run.live.snapshot());
        let states: Vec<_> = states
            .into_iter()
            .filter(|(zone, ..)| *zone == id())
            .collect();
        let view = manager.zones().zone_view().unwrap();
        let seen = view.zones().unwrap()[&id()].serving.clone();
        let first = states
            .first()
            .map(|(_, state, reason)| (*state, Arc::clone(reason)));
        assert_eq!(seen, first);
        match &states[..] {
            [] => None,
            [(_, ZoneState::Unsettled, reason)] => Some(reason.to_string()),
            other => panic!("{other:?}"),
        }
    }

    fn state(&self, name: &str) -> CommandState {
        state_of(&self.run.manager, &CommandId::new(name).unwrap())
    }
}

fn has(zone: &Zone, name: &str) -> bool {
    let owner = dns_proto::Name::from_text(&format!("{name}.{APEX}")).unwrap();
    zone.holds().any(|record| record.name == owner)
}

/// A trigger that makes the ledger refuse `change` of each command with `when`.
fn stops(change: &str, when: &str) -> String {
    format!(
        "CREATE TEMP TRIGGER stops_b BEFORE {change} ON commands WHEN {when} \
         BEGIN SELECT RAISE(ABORT, 'a ledger that fails for a test'); END;"
    )
}

/// A table that stands before the one of the ledger and has none of its columns.
const NO_READ: &str = "CREATE TEMP TABLE commands (other)";

/// A trigger that makes the store refuse each move of a row.
const NO_ROW: &str = "CREATE TRIGGER no_row BEFORE UPDATE ON witness \
     BEGIN SELECT RAISE(ABORT, 'a store that fails for a test'); END;";

/// Run `sql` on the state file, as another program does.
fn state(fixture: &Fixture, sql: &str) {
    in_state(&fixture.root(), sql);
}

/// [`state`] on the state root `root`.
fn in_state(root: &std::path::Path, sql: &str) {
    let state = rusqlite::Connection::open(root.join(state::STATE_FILE)).unwrap();
    state.execute_batch(sql).unwrap();
}

/// Send the update `b`, whose row the store refuses from the look before the append on.
fn send_with_no_row(server: &Updated, fixture: &Fixture) -> Done {
    server.send_by("b", 9, &|| {
        state(fixture, NO_ROW);
        Some(server.shares.one())
    })
}

/// How many transactions the journal of the zone has.
fn frames(fixture: &Fixture) -> usize {
    let journal = std::fs::read(fixture.root().join("zones/example-test/updates.jnl")).unwrap();
    zone::journal::outline(&journal).unwrap().frames.len()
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

/// Write each update of the zone into its files.
fn checkpointed(manager: &ConfigManager) {
    let by = (
        crate::command::tests::by_hand(),
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::server(),
    );
    let at = UnixSeconds::new(NOW + 1);
    manager.zones().checkpoint(&id(), by, at).unwrap();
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
/// on it gives the zone with it, once it is signed. In the process that goes on, the next update ends
/// it first, so each of them has one frame.
/// Breaks: the entry comes after the frame. The doubt ends with the panic. A frame whose append
/// returned is taken back. A later turn appends again.
#[test]
fn a_stop_at_each_step_of_an_update_is_settled_by_the_next_turn_or_start() {
    for step in [
        Step::Version,
        Step::Begun,
        Step::Frame,
        Step::Row,
        Step::Served,
    ] {
        for goes_on in [true, false] {
            let (fixture, keys, serial) = signed();
            let server = Updated::of(&fixture, &keys);
            let earlier = frames(&fixture);
            STOP_AFTER.set(Some(step));
            let stopped = catch_unwind(AssertUnwindSafe(|| server.send("b", 9)));
            assert!(stopped.is_err(), "{step:?}");
            let has_frame = !matches!(step, Step::Version | Step::Begun);
            if goes_on {
                let is_open = step != Step::Version;
                assert_eq!(server.shares.is_in_doubt(), is_open, "{step:?}");
                let next = server.send("c", 9);
                assert!(
                    matches!(next, Ok(UpdateDone::Applied)),
                    "{step:?}: {next:?}"
                );
                assert_eq!(server.has("b"), has_frame, "{step:?}");
                if has_frame {
                    assert_eq!(server.state("b"), CommandState::Activated, "{step:?}");
                }
                assert!(!server.shares.is_in_doubt(), "{step:?}");
                assert_eq!(server.is_unsettled(), None, "{step:?}");
                let new = usize::from(has_frame) + 1;
                assert_eq!(frames(&fixture), earlier + new, "{step:?}");
            }
            drop(server);

            let server = Updated::of(&fixture, &keys);
            let renewed = server.run.renew(T0);
            assert!(
                matches!(renewed, Renewed::Same | Renewed::Moved { .. }),
                "{step:?}: {renewed:?}"
            );
            assert_eq!(server.has("b"), has_frame, "{step:?}");
            assert_eq!(server.has("c"), goes_on, "{step:?}");
            let state = match step {
                Step::Version => None,
                Step::Begun => Some(CommandState::Failed),
                _ => Some(CommandState::Activated),
            };
            let row = server
                .run
                .manager
                .control
                .get(&CommandId::new("b").unwrap());
            assert_eq!(row.unwrap().map(|row| row.state), state, "{step:?}");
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

/// An append that failed says nothing of the disk, so the server takes the frame back. Where that
/// works at once, the client hears SERVFAIL. Else it hears nothing, and no update, no renewal and no
/// save goes on until a later turn takes the frame back. A start asks the journal.
/// Breaks: a failed append hears SERVFAIL before the proof. A take-back that failed counts as done.
/// The doubt ends before the proof. A renewal or a save goes on. The zone is not named as unsettled,
/// or the view of the zones is not built again. A frame stays.
#[test]
fn an_append_that_failed_is_taken_back() {
    let note = |name| crate::command::tests::command(name, replace("server.toml", "# a note\n"));
    for (case, is_there) in [("write", false), ("torn", false), ("sync", true)] {
        for fails in [0, 1, 2, 3] {
            let says = (case, fails);
            let (fixture, keys, serial) = signed();
            let server = Updated::of(&fixture, &keys);
            let earlier = frames(&fixture);
            match case {
                "write" => FAIL_NEXT_APPEND.set(true),
                "torn" => {
                    TEAR_NEXT_APPEND.set(true);
                    KEEP_NEXT_TAIL.set(true);
                }
                _ => FAIL_NEXT_SYNC.set(true),
            }
            // One of the three calls of the take-back fails. The first one leaves the frame for a start.
            let fail = |at: usize| {
                let at = if fails == 3 { 0 } else { at };
                RETRACT_FAILS_AT.set((fails > 0).then_some(at));
            };
            fail(0);
            let done = server.send("b", 9);
            KEEP_NEXT_TAIL.set(false);
            assert_eq!(server.run.serves(), Ok(serial), "{says:?}");
            if fails == 0 {
                assert!(!is_not_known(&done), "{says:?}: {done:?}");
                let code = done.unwrap_err().rcode();
                assert_eq!(code, dns_proto::Rcode::SERVFAIL, "{says:?}");
            } else {
                assert!(is_not_known(&done), "{says:?}: {done:?}");
                let reason = server.is_unsettled().unwrap();
                assert!(reason.contains("tries again"), "{says:?}: {reason}");
                fail(1);
                assert!(is_not_known(&server.send("c", 9)), "{says:?}");
                fail(2);
                let renewed = server.run.renew(T0 + 20 * DAY);
                assert!(
                    matches!(renewed, Renewed::Waits(_)),
                    "{says:?}: {renewed:?}"
                );
                assert_eq!(server.state("b"), CommandState::Received, "{says:?}");
                assert!(server.shares.is_in_doubt(), "{says:?}");
                // A generation would read the journal of the zone.
                fail(0);
                let saved = (server.run.manager).submit(note("n1"), UnixSeconds::new(NOW + 80));
                assert!(saved.is_err(), "{says:?}: {saved:?}");
            }
            // The timer, the next save, or no turn ends it.
            match fails {
                1 => server
                    .run
                    .manager
                    .zones()
                    .signing()
                    .settle_open(UnixSeconds::new(NOW + 81)),
                2 => {
                    let saved = (server.run.manager).submit(note("n2"), UnixSeconds::new(NOW + 81));
                    assert!(saved.is_ok(), "{says:?}: {saved:?}");
                }
                _ => {}
            }
            if fails < 3 {
                assert_eq!(server.state("b"), CommandState::Failed, "{says:?}");
                assert!(!server.shares.is_in_doubt(), "{says:?}");
                assert_eq!(server.is_unsettled(), None, "{says:?}");
                assert_eq!(frames(&fixture), earlier, "{says:?}");
                assert_eq!(fixture.files(), (true, false), "{says:?}");
                let done = server.send("e", 9);
                assert!(
                    matches!(done, Ok(UpdateDone::Applied)),
                    "{says:?}: {done:?}"
                );
                assert_eq!(frames(&fixture), earlier + 1, "{says:?}");
                assert_eq!(server.run.serves(), Ok(serial + 1), "{says:?}");
            }
            drop(server);

            let server = Updated::of(&fixture, &keys);
            server.run.renew(T0);
            assert_eq!(server.has("b"), is_there && fails == 3, "{says:?}");
            assert_eq!(server.has("e"), fails < 3, "{says:?}");
            assert_eq!(server.is_unsettled(), None, "{says:?}");
            assert!(!server.shares.is_in_doubt(), "{says:?}");
            let done = server.send("d", 9);
            assert!(
                matches!(done, Ok(UpdateDone::Applied)),
                "{says:?}: {done:?}"
            );
        }
    }
}

/// A row whose write gave an error is proven in the same turn: one that is there serves, and one that
/// is not is written again. The client hears NOERROR, and the journal has one frame.
/// Breaks: the error alone decides. The frame is written again.
#[test]
fn a_row_that_failed_once_is_settled_in_its_turn() {
    for landed in [true, false] {
        let (fixture, keys, serial) = signed();
        let server = Updated::of(&fixture, &keys);
        let earlier = frames(&fixture);
        server.run.store(|store| match landed {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        });
        let done = server.send("b", 9);
        assert!(
            matches!(done, Ok(UpdateDone::Applied)),
            "{landed}: {done:?}"
        );
        assert_eq!(server.run.serves(), Ok(serial + 1), "{landed}");
        assert_eq!(fixture.serial(), serial + 1, "{landed}");
        assert_eq!(server.state("b"), CommandState::Activated, "{landed}");
        assert_eq!(server.is_unsettled(), None, "{landed}");
        assert!(!server.shares.is_in_doubt(), "{landed}");
        assert_eq!(frames(&fixture), earlier + 1, "{landed}");
    }
}

/// A row that the store refuses after the frame leaves the update with no known end. Once the store
/// takes it, a later turn serves the version, also where the ledger refuses the end at first. A
/// restart in place of that turn serves it too.
/// Breaks: the update hears SERVFAIL. The frame is taken back. The zone serves the version with no
/// row. The version counts twice in the room of the set. The open work prints its records.
#[test]
fn a_row_that_is_refused_after_the_frame_is_written_by_a_later_turn() {
    for case in ["turn", "ledger", "start"] {
        let (fixture, keys, serial) = signed();
        let server = Updated::of(&fixture, &keys);
        let earlier = frames(&fixture);
        let done = send_with_no_row(&server, &fixture);
        assert!(is_not_known(&done), "{case}: {done:?}");
        assert!(is_not_known(&server.send("c", 9)), "{case}");
        assert_eq!(server.run.serves(), Ok(serial), "{case}");
        assert_eq!(fixture.serial(), serial, "{case}");
        assert!(server.is_unsettled().is_some(), "{case}");
        assert!(server.shares.is_in_doubt(), "{case}");
        let open = {
            let held = server.run.manager.hold_for(Purpose::Read).unwrap();
            format!("{:?}", held.locked().unsettled().of(&id()))
        };
        assert!(open.contains("JournalWork") && open.len() < 200, "{open}");
        state(&fixture, "DROP TRIGGER no_row");
        let settle = |at| {
            let signing = server.run.manager.zones().signing();
            signing.settle_open(UnixSeconds::new(NOW + at));
        };
        match case {
            "turn" => {
                // The set has room for the version once.
                let reserve = server.run.live.record_reserve();
                let served = server.run.zone().served_count();
                assert!(reserve.pending() > 0);
                reserve.set(zone::MAX_SET_RECORDS - served - reserve.pending());
                settle(80);
                assert_eq!(reserve.pending(), 0);
                reserve.set(0);
            }
            "ledger" => {
                server.ledger(&stops("UPDATE OF state", "TRUE"));
                settle(80);
                assert!(server.has("b") && server.shares.is_in_doubt());
                assert_eq!(server.is_unsettled(), None);
                server.ledger("DROP TRIGGER stops_b");
                settle(90);
            }
            _ => {}
        }
        let server = match case {
            "start" => {
                drop(server);
                let server = Updated::of(&fixture, &keys);
                server.run.renew(T0);
                server
            }
            _ => server,
        };
        assert!(server.has("b") && !server.has("c"), "{case}");
        assert_eq!(server.run.serves(), Ok(serial + 1), "{case}");
        assert_eq!(fixture.serial(), serial + 1, "{case}");
        assert_eq!(server.state("b"), CommandState::Activated, "{case}");
        assert_eq!(server.is_unsettled(), None, "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
        assert_eq!(frames(&fixture), earlier + 1, "{case}");
        let done = server.send("d", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{case}: {done:?}");
    }
}

/// A row that this server did not write stops the zone. The update keeps no known end, so no client
/// hears SERVFAIL for one and no save goes on. The stop stands where the old row comes back, also
/// where its publication panicked. A start ends the update.
/// Breaks: the row is written over. The doubt or the work ends with the stop. A later turn takes the
/// stopped zone for its own. The recorded stop is not asked, or is not given to the clients. A text
/// promises a later try.
#[test]
fn another_row_after_the_frame_stops_the_zone() {
    let note = crate::command::tests::command("note", replace("server.toml", "# a note\n"));
    let says_restart = |text: String| {
        let is_right = text.contains("restart") && !text.contains("again each minute");
        assert!(is_right, "{text}");
    };
    for case in ["back", "panic", "start"] {
        let (fixture, keys, serial) = signed();
        let mut server = Updated::of(&fixture, &keys);
        let panics = Arc::new(AtomicBool::new(false));
        let panics_once = Arc::clone(&panics);
        server.run.manager =
            (server.run.manager).with_zones_commit(Box::new(move |_: &Arc<Zones>| {
                assert!(!panics_once.swap(false, Ordering::SeqCst), "for a test");
            }));
        let done = send_with_no_row(&server, &fixture);
        assert!(is_not_known(&done), "{case}: {done:?}");
        let other = "DROP TRIGGER no_row; UPDATE witness SET serial = serial + 7";
        state(&fixture, other);
        if case == "panic" {
            panics.store(true, Ordering::SeqCst);
            let stopped = catch_unwind(AssertUnwindSafe(|| server.send("c", 9)));
            assert!(stopped.is_err());
            assert!(server.run.zone().explicit_stop().is_none());
        } else {
            for name in ["c", "d"] {
                let done = server.send(name, 9);
                assert!(is_not_known(&done), "{case}, {name}: {done:?}");
                says_restart(done.unwrap_err().to_string());
                let zone = server.run.zone();
                says_restart(zone.explicit_stop().unwrap().to_string());
                assert_eq!(fixture.serial(), serial + 7, "{case}, {name}");
            }
        }
        if case != "start" {
            state(&fixture, "UPDATE witness SET serial = serial - 7");
            assert!(is_not_known(&server.send("e", 9)), "{case}");
            assert_eq!(fixture.serial(), serial, "{case}");
        }
        assert!(server.run.zone().explicit_stop().is_some(), "{case}");
        assert!(server.shares.is_in_doubt(), "{case}");
        assert_eq!(server.state("b"), CommandState::Received, "{case}");
        let saved = (server.run.manager).submit(note.clone(), UnixSeconds::new(NOW + 80));
        says_restart(saved.unwrap_err().logged().to_string());
        drop(server);

        let server = Updated::of(&fixture, &keys);
        server.run.renew(T0);
        assert!(server.has("b") && !server.has("c"), "{case}");
        assert_eq!(server.state("b"), CommandState::Activated, "{case}");
        assert!(!server.shares.is_in_doubt(), "{case}");
        assert_eq!(server.is_unsettled(), None, "{case}");
        let done = server.send("f", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{case}: {done:?}");
    }
}

/// Another row that the turn of the update itself finds stops the zone too, and the words promise no
/// later try.
/// Break: the words of the first turn do not look at the stop.
#[test]
fn another_row_in_the_turn_of_the_update_stops_the_zone() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let done = server.send_by("b", 9, &|| {
        state(&fixture, "UPDATE witness SET serial = serial + 7");
        Some(server.shares.one())
    });
    assert!(is_not_known(&done), "{done:?}");
    let says = done.unwrap_err().to_string();
    assert!(says.contains("restart the server"), "{says}");
    assert!(!says.contains("again each minute"), "{says}");
    assert!(server.run.zone().explicit_stop().is_some());
    assert_eq!(fixture.serial(), serial + 7);
}

/// An append that returned, and a panic before the server took note of it: the next turn takes the
/// frame back. The frame of the update before it was answered, so it stays, and the row stays too.
/// Break: the work stands only after the append.
#[test]
fn a_frame_that_the_server_took_no_note_of_is_taken_back() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    let done = server.send("a1", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    let (earlier, row) = (frames(&fixture), fixture.row());
    STOP_AFTER.set(Some(Step::Append));
    let stopped = catch_unwind(AssertUnwindSafe(|| server.send("b", 9)));
    assert!(stopped.is_err());
    assert_eq!(frames(&fixture), earlier + 1);
    assert!(server.shares.is_in_doubt());
    let signing = server.run.manager.zones().signing();
    signing.settle_open(UnixSeconds::new(NOW + 80));
    assert_eq!(frames(&fixture), earlier);
    assert_eq!(fixture.row(), row);
    assert_eq!(server.state("b"), CommandState::Failed);
    assert!(!server.shares.is_in_doubt());
    drop(server);

    let server = Updated::of(&fixture, &keys);
    server.run.renew(T0);
    assert!(server.has("a1") && !server.has("b"));
    assert_eq!(server.run.serves(), Ok(serial + 1));
}

/// A turn that publishes what an earlier one left keeps the books of the checkpoint: the size and the
/// bound of the text at the new place, and that the zone is due.
/// Breaks: a book is not kept. A version that serves already ends the turn.
#[test]
fn a_publication_that_is_tried_again_keeps_the_books() {
    for case in ["row", "publication", "served"] {
        let (fixture, keys, serial) = signed();
        let mut server = Updated::of(&fixture, &keys);
        crate::set_checkpoint_limits_for_tests(&server.run.manager, 1, u64::MAX);
        let panics = AtomicBool::new(case == "publication");
        server.run.manager =
            (server.run.manager).with_zones_commit(Box::new(move |_: &Arc<Zones>| {
                assert!(!panics.swap(false, Ordering::SeqCst), "for a test");
            }));
        STOP_AFTER.set(match case {
            "row" => Some(Step::Row),
            "served" => Some(Step::Served),
            _ => None,
        });
        let stopped = catch_unwind(AssertUnwindSafe(|| server.send("b", 9)));
        assert!(stopped.is_err(), "{case}");
        // What an earlier try left there says nothing of this one.
        let books = || server.run.manager.checkpoints.lock().unwrap();
        books().sizes.clear();
        books().texts.clear();
        books().due.clear();
        let signing = server.run.manager.zones().signing();
        signing.settle_open(UnixSeconds::new(NOW + 80));
        assert_eq!(server.run.serves(), Ok(serial + 1), "{case}");
        assert_eq!(server.state("b"), CommandState::Activated, "{case}");
        let journal = std::fs::read(fixture.root().join("zones/example-test/updates.jnl")).unwrap();
        let read = zone::journal::outline(&journal).unwrap();
        let place = JournalPlace {
            journal: read.header.id.octets(),
            sequence: read.frames.last().unwrap().sequence,
        };
        let place = format!("{place:?}");
        let books = books();
        let size = format!("{:?}", books.sizes.get(&id()));
        let text = format!("{:?}", books.texts.get(&id()));
        let due = format!("{:?}", books.due.get(&id()));
        for (book, says) in [("size", size), ("text", text), ("due", due)] {
            assert!(says.contains(&place), "{case}, {book}: {says}");
        }
    }
}

/// While an update waits for its row, a change of another zone is judged beside its version. So no
/// other zone takes a record that the waiting version cannot stand beside, and a later turn serves it.
/// Break: the version that waits does not count.
#[test]
fn another_zone_is_judged_beside_the_version_that_waits() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    add_room_zone(&server.run.manager);
    let mail = b"\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x13\x00\x0a\x04host\x05other\x04test\x00";
    let client = Client {
        wanted: &|| true,
        commits: &|| {
            state(&fixture, NO_ROW);
            Some(server.shares.one())
        },
        deadline: None,
    };
    let at = UnixSeconds::new(NOW + 70);
    let zones = server.run.manager.zones();
    let waiting = update("b", update_of(mail, b"\x01b"));
    let done = zones.submit_update_while(waiting, at, client, &|| at);
    assert!(is_not_known(&done), "{done:?}");
    state(&fixture, "DROP TRIGGER no_row");

    let alias = b"\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x0f\x02ns\x05other\x04test\x00";
    let alias = command_other("o1", update_in(OTHER, alias, b"\x04host"));
    let done = zones.submit_update(alias, at);
    let is_refused = matches!(done, Err(UpdateFailed::Refused { .. }));
    assert!(is_refused, "{done:?}");
    let other = fixture.root().join("zones/other-test/updates.jnl");
    assert!(!other.exists());
    // One that the version can stand beside goes through.
    let done = zones.submit_update(other_command("o2", 7), at);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");

    zones.signing().settle_open(UnixSeconds::new(NOW + 80));
    assert!(server.has("b"));
    assert_eq!(server.state("b"), CommandState::Activated);
    assert!(!server.shares.is_in_doubt());
}

/// A ledger that does not take the end of a served update leaves it with no answer. The next update
/// ends it first, by its frame.
/// Breaks: the client hears NOERROR. Nothing ends the command.
#[test]
fn a_ledger_that_failed_after_the_update_is_asked_again() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    server.ledger(&stops("UPDATE OF state", "TRUE"));
    let done = server.send("b", 9);
    assert!(is_not_known(&done), "{done:?}");
    assert_eq!(server.run.serves(), Ok(serial + 1));
    assert!(server.shares.is_in_doubt());
    server.ledger("DROP TRIGGER stops_b");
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
    for case in ["clock", "back", "room", "client", "key", "ttl"] {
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
            // One second above the longest that a signed zone takes.
            "ttl" => {
                let rest = [0, 1, 0, 1, 0, 5, 0x46, 1, 0, 4, 192, 0, 2, 9];
                server.send_update(case, update_of(&rest, b"\x03ttl"), &|| {
                    Some(server.shares.one())
                })
            }
            _ => server.send(case, 9),
        };
        let code = done.as_ref().unwrap_err().rcode();
        let right = match case {
            "room" | "ttl" => dns_proto::Rcode::REFUSED,
            _ => dns_proto::Rcode::SERVFAIL,
        };
        assert_eq!(code, right, "{case}: {done:?}");
        assert!(!is_not_known(&done), "{case}: {done:?}");
        // A client that heard its answer already has no use for a row.
        let command = CommandId::new(case).unwrap();
        let recorded = server.run.manager.control.get(&command).unwrap();
        let state = (case != "client").then_some(CommandState::Failed);
        assert_eq!(recorded.map(|row| row.state), state, "{case}");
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
    for case in ["clock", "stop", "ledger", "row", "again", "room", "gone"] {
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
                "ledger" => server.ledger(NO_READ),
                "row" => server.ledger(&stops("INSERT", "true")),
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
                    // The row comes after the commit, and then the update says what became of it.
                    let is_silent = is_in_doubt && case != "row";
                    assert_eq!(is_not_known(&done), is_silent, "{says:?}: {done:?}");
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
        deadline: None,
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
/// Breaks: the start takes no share. The share stays after the end of the command. A command whose
/// zones the ledger lost puts no zone in doubt.
#[test]
fn a_start_with_an_update_that_waits_is_in_doubt() {
    for has_zones in [true, false] {
        let (fixture, keys, _) = signed();
        let server = Updated::of(&fixture, &keys);
        STOP_AFTER.set(Some(Step::Frame));
        assert!(catch_unwind(AssertUnwindSafe(|| server.send("b", 9))).is_err());
        if !has_zones {
            server.ledger("DELETE FROM command_zones WHERE command = 'b'");
        }
        drop(server);
        // The start cannot take the prepared version, so the frame waits for the next one.
        std::fs::remove_file(fixture.path(Which::Next)).unwrap();
        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.state("b"), CommandState::Received, "{has_zones}");
        assert!(server.shares.is_in_doubt(), "{has_zones}");
        moved(&server.run.renew(T0));
        assert_eq!(server.state("b"), CommandState::Activated, "{has_zones}");
        assert!(!server.shares.is_in_doubt(), "{has_zones}");
        assert!(server.has("b"), "{has_zones}");
    }
}

/// The take-back of the recovery fails, and the one of the replay after it works. The update has no
/// frame, so the same start ends it and its doubt. An update whose frame is there stays.
/// Breaks: only the recovery ends such an update. The proof is not asked for.
#[test]
fn a_start_that_proves_later_that_no_frame_is_there_ends_the_update() {
    for (step, calls) in [(Step::Begun, 0), (Step::Begun, 3), (Step::Frame, 0)] {
        let (fixture, keys, _) = signed();
        let server = Updated::of(&fixture, &keys);
        STOP_AFTER.set(Some(step));
        assert!(catch_unwind(AssertUnwindSafe(|| server.send("b", 9))).is_err());
        drop(server);
        if step == Step::Frame {
            std::fs::remove_file(fixture.path(Which::Next)).unwrap();
        }
        RETRACT_FAILS_AT.set(Some(calls));
        let server = Updated::of(&fixture, &keys);
        let says = (step, calls);
        // The replay of a journal with a frame makes the one take-back that fails.
        let left = RETRACT_FAILS_AT.take();
        assert_eq!(left, None, "{says:?}");
        let state = match step {
            Step::Begun => CommandState::Failed,
            _ => CommandState::Received,
        };
        assert_eq!(server.state("b"), state, "{says:?}");
        assert_eq!(server.shares.is_in_doubt(), step != Step::Begun, "{says:?}");
        if says == (Step::Begun, 0) {
            let done = server.send("c", 9);
            assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
        }
    }
}

/// The first update of a zone whose journal the start did not prove stops before its frame. Its
/// prepared version blocks nothing: the next update goes on in the same process.
/// Break: the end of the journal is not kept before the version is written.
#[test]
fn a_version_with_no_frame_blocks_no_later_update() {
    for case in ["no journal", "gone", "signed later"] {
        let fixture = match case {
            "no journal" => Fixture::with_no_journal(),
            _ => Fixture::left_by(checkpointed).0,
        };
        let keys = key_octets(1);
        moved(&Run::of(&fixture, Some(&keys)).renew(T0));
        if case == "gone" {
            let journal = fixture.root().join("zones/example-test/updates.jnl");
            std::fs::remove_file(journal).unwrap();
            fixture.states_not_frozen();
        }
        let server = Updated::of(&fixture, &keys);
        server.run.renew(T0);
        let locked = server.run.manager.hold_for(Purpose::Read).unwrap();
        if case == "signed later" {
            locked.locked().unsettled().forget_start();
        }
        drop(locked);
        STOP_AFTER.set(Some(Step::Version));
        let stopped = catch_unwind(AssertUnwindSafe(|| server.send("b", 9)));
        assert!(
            stopped.is_err(),
            "{case}: {stopped:?}, {}",
            answers(&server.run.live, APEX)
        );
        let done = server.send("c", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{case}: {done:?}");
        assert!(server.has("c") && !server.has("b"), "{case}");
    }
}

/// The applier asks for the doubt of an update that it turns away in the turn of that update, because
/// the next turn can end the doubt.
/// Break: it asks once its lock is gone.
#[test]
fn the_doubt_is_asked_for_before_the_next_turn() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    let _doubt = server.shares.one();
    server.ledger(NO_READ);
    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asked = Arc::clone(&held);
    server.shares.asks(move || {
        let has_the_gate = crate::gate::held_on_this_thread() > 0;
        asked.lock().unwrap().push(has_the_gate);
    });
    let done = server.send("c", 9);
    assert!(is_not_known(&done), "{done:?}");
    assert_eq!(*held.lock().unwrap(), [false, true]);
}

/// A generation that bars each writer turns an update away with no turn of its own. The doubt of the zone
/// can end or begin between that and the answer, and the client hears nothing in each case.
/// Breaks: the doubt from before the refusal does not count. The one from after it does not.
#[test]
fn a_doubt_beside_a_refused_turn_counts() {
    use crate::command::applying::owner::{State, tests::hold};
    for ends in [true, false] {
        let (fixture, keys, _) = signed();
        let server = Updated::of(&fixture, &keys);
        hold(&server.run.manager, Some(State::OtherKind));
        let shares = server.shares.clone();
        let mut share = ends.then(|| shares.one());
        let mut asked = 0;
        server.shares.asks(move || {
            asked += 1;
            if asked == 2 {
                share = (!ends).then(|| shares.one());
            }
            assert_eq!(share.is_some(), ends == (asked == 1));
        });
        let done = server.send("c", 9);
        assert!(is_not_known(&done), "{ends}: {done:?}");
        server.shares.asks(|| {});
        assert!(!server.shares.is_in_doubt());
        let done = server.send("c", 9);
        assert!(done.is_err() && !is_not_known(&done), "{done:?}");
    }
}

/// The ledger refuses the end of one served update alone. A save of another file and a renewal go
/// through beside it, and a later update waits. After a restart the update is at its end, each frame
/// is in the journal once, and no serial went back.
/// Break: the start ends no command of a frame that a later version covers.
#[test]
fn a_save_and_a_renewal_beside_an_end_that_the_ledger_refused_lose_nothing() {
    let (fixture, keys, serial) = signed();
    let journal = fixture.root().join("zones/example-test/updates.jnl");
    let frames = || -> Vec<[u8; 16]> {
        let read = zone::journal::outline(&std::fs::read(&journal).unwrap()).unwrap();
        read.frames.iter().map(|frame| frame.command).collect()
    };
    let before = frames();
    let server = Updated::of(&fixture, &keys);
    server.ledger(&stops("UPDATE OF state", "OLD.id = 'b'"));
    assert!(is_not_known(&server.send("b", 9)));
    let revision = server.run.live.snapshot().revision;
    let note = crate::command::tests::command("note", replace("server.toml", "# a note\n"));
    let saved = server.run.manager.submit(note, UnixSeconds::new(NOW + 80));
    assert!(saved.is_ok(), "{saved:?}");
    assert!(server.run.live.snapshot().revision > revision);
    assert_eq!(server.run.serves(), Ok(serial + 1));
    assert!(is_not_known(&server.send("c", 9)));
    moved(&server.run.renew(T0 + 20 * DAY));
    assert_eq!(server.run.serves(), Ok(serial + 2));
    assert_eq!(server.state("b"), CommandState::Received);
    assert!(server.shares.is_in_doubt());
    drop(server);

    let server = Updated::of(&fixture, &keys);
    server.run.renew(T0 + 20 * DAY);
    assert_eq!(server.state("b"), CommandState::Activated);
    assert!(server.has("b") && !server.has("c"));
    assert!(!server.shares.is_in_doubt());
    let after = frames();
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.iter().collect::<BTreeSet<_>>().len(), after.len());
    assert_eq!(server.run.serves(), Ok(serial + 2));
    assert_eq!(fixture.serial(), serial + 2);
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
                checkpointed(manager);
            }
        });
        let keys = key_octets(1);
        let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
        let source = fixture.zone.source_digest();
        std::fs::remove_file(fixture.root().join("zones/example-test/updates.jnl")).unwrap();
        if case == "nothing" {
            let server = Updated::of(&fixture, &keys);
            assert_eq!(server.run.serves(), Err(String::from("freeze-uncertain")));
        }
        // The doubt of a freeze stops no case below. No statement is taken where the journal is lost.
        if case != "transaction" {
            fixture.states_not_frozen();
        }
        if case == "command" {
            fixture.leave_received(&CommandId::new("u1").unwrap());
        }
        let server = Updated::with(&fixture, &keys, |manager| {
            if case == "ledger" {
                let ledger = manager.control.lock_for_tests();
                let hides = "CREATE TEMP TABLE journal_links (unread)";
                ledger.execute_batch(hides).unwrap();
            }
        });
        let stop = match case {
            "nothing" => None,
            "transaction" => Some("the journal does not reach sequence 1 of journal"),
            "command" => Some("a waiting command can have written to it"),
            _ => Some("the journal is missing, and the ledger cannot be read"),
        };
        if let Some(stop) = stop {
            let says = answers(&server.run.live, APEX);
            assert!(says.contains(stop), "{case}: {says}");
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
