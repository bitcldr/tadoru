//! The end of a hold on a running server, from the answer of a person to what a start finds after it.

use signer::KeyFileId;
use tadoru_core::rights::Authority;
use tadoru_core::{Acting, Clock, CommandState, WayIn};
use zone_store::journal::{FAIL_NEXT_SYNC, RETRACT_FAILS_AT};
use zone_store::signed_zones::{SettleError, Which};
use zone_store::zone_clock::Sample;

use super::*;
use crate::command::Freeze;
use crate::command::applying::owner::State;
use crate::command::journal::updates::tests::generation_of_files;
use crate::command::signing::guard::tests::{at as answers, hold, id, name, word};
use crate::command::signing::preview::OfferedWay;
use crate::command::signing::preview::hooks::RECORDS_READ;
use crate::command::signing::renew::hooks::BEFORE_SETTLE;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::start::tests::Fixture;
use crate::command::signing::turn::hooks;
use crate::command::signing::word_bound::tests::{is_refused, says};
use crate::command::tests::{replace, roots_of};
use crate::command::witness::restore_keys::tests::{Files, key};
use crate::command::witness::tests::sweeps::clock_with;
use crate::command::witness::tests::{NOW, offline, state_root};
use crate::generation::pointer_sync::fail_pointer_sync_for_tests;

const APEX: &str = "example.test";
const DAY: i64 = 24 * 60 * 60;

fn command(name: &str) -> CommandId {
    CommandId::new(name).unwrap()
}

/// A server that runs on `fixture`, whose zone is held, with its key file and its clock.
struct Server {
    manager: ConfigManager,
    live: Arc<Live>,
    _clock: tempfile::TempDir,
}

impl Server {
    fn of(fixture: &Fixture, files: &Files, gate: Clock) -> Self {
        let (manager, live) = fixture.start().unwrap();
        let files = files.clone();
        let manager = crate::command::with_key_files(manager, move || Ok(Box::new(files.clone())));
        let (dir, clock) = clock_with(u64::try_from(NOW).unwrap() + 60, gate);
        assert!(manager.signing_clock.set(Arc::new(clock)).is_ok());
        manager.set_wall_clock_for_tests(|| NOW + 60);
        Self {
            manager,
            live,
            _clock: dir,
        }
    }

    /// The id of the way `serve` of a new preview.
    fn ask(&self) -> AskId {
        let shown = self
            .manager
            .zones()
            .signing()
            .preview_override("a", &name(APEX));
        let shown = shown.unwrap();
        let ways = shown.ways.iter();
        let mut serve = ways.filter(|(way, _)| *way == OverrideWay::Serve);
        match &serve.next().unwrap().1 {
            OfferedWay::Open { ask, .. } => *ask,
            OfferedWay::Closed { reason } => panic!("{reason}"),
        }
    }

    fn release(&self, by: &str, ask: &AskId) -> Result<String, OverrideError> {
        self.manager.release_hold(&NewRelease {
            command: &command(by),
            actor: "a",
            by: &Acting::socket("a"),
            authority: &Authority::Socket,
            apex: &name(APEX),
            ask,
            teller: Teller::Server,
            rests: None,
        })
    }

    /// The serial that the zone serves signed, or the first word of its stop.
    fn serves(&self) -> Result<u32, String> {
        let says = answers(&self.live, APEX);
        if says != "serves" {
            return Err(word(&says).to_owned());
        }
        let zones = self.live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        assert!(zone.signed().is_some());
        Ok(zone.served_soa().serial.value())
    }

    /// The state of the audit row of the command `by`, or `None` for no row.
    fn state(&self, by: &str) -> Option<AuditState> {
        let row = self.manager.control.signing_override(&command(by)).unwrap();
        row.map(|row| row.state)
    }

    /// Whether the zone is held, and whether the receipt of `by` is there.
    fn facts(&self, by: &str) -> (bool, bool) {
        let held = self.manager.witness_lock();
        let held = held.as_ref().unwrap();
        let receipt = held.on_signing(None, |store, _| store.decision(&command(by)));
        let is_held = held.protected().is_held(&name(APEX));
        (is_held, receipt.unwrap().is_some())
    }

    fn store(&self, call: impl FnOnce(&state::SerialWitness)) {
        let held = self.manager.witness_lock();
        let done = held.as_ref().unwrap().on_signing(None, |store, _| {
            call(store);
            Ok(())
        });
        done.unwrap();
    }

    fn is_frozen(&self) -> bool {
        let zones = self.live.snapshot().zones.clone();
        zones.iter().any(|zone| zone.frozen().is_some())
    }

    fn owes(&self) -> bool {
        let applying = self.manager.hold_plain();
        applying.locked().unsettled().of(&id()).is_some()
    }
}

fn reload(manager: &ConfigManager) {
    manager.witness_lock().as_mut().unwrap().reload().unwrap();
}

/// A held zone with its key file.
fn held() -> (Fixture, Files) {
    let fixture = Fixture::new();
    hold(&fixture.dir, APEX);
    let files = Files::new();
    files.put(&id(), &key(APEX).0);
    (fixture, files)
}

/// The end of a hold signs the zone with its key file, moves the row, ends the audit row as applied
/// and lets the receipt go. A repeat gives the same answer and writes nothing, and the version serves
/// after a restart, where a renewal has nothing to do.
/// Breaks: the clients keep the stop. The audit row stays open, or names another one who asked. A
/// repeat is a new override.
#[test]
fn the_end_of_a_hold_serves_a_new_version() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let before = fixture.serial();
    assert!(server.serves().is_err());
    let ask = server.ask();
    let answer = server.release("r1", &ask).unwrap();
    let serial = server.serves().unwrap();
    assert!(serial > before);
    assert!(answer.ends_with(&serial.to_string()), "{answer}");
    assert_eq!(fixture.serial(), serial);
    assert_eq!(fixture.files(), (true, false));
    assert_eq!(server.state("r1"), Some(AuditState::Applied));
    let given = server.manager.control.override_given(&command("r1"));
    let given = given.unwrap().unwrap();
    assert_eq!(
        (given.id.as_deref(), given.how),
        (Some("a"), Some(WayIn::Socket))
    );
    assert_eq!(server.facts("r1"), (false, false));
    assert!(!server.owes());
    assert_eq!(server.live.snapshot().zones.withheld_alone().count(), 0);

    assert_eq!(server.release("r1", &ask), Ok(answer));
    assert_eq!(fixture.serial(), serial);
    drop(server);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    assert_eq!(server.serves(), Ok(serial));
    let clock = server.manager.signing_clock.get().unwrap();
    let renewed = server.manager.zones().renew_signatures(&id(), clock);
    assert!(
        matches!(renewed, crate::command::Renewed::Same),
        "{renewed:?}"
    );
}

/// Where the row names a version that is whole, of this key file and in its time, the zone serves that
/// one, with no new serial. After its time it gets a new one.
/// Breaks: a new version is made each time. The time is not asked.
#[test]
fn a_version_that_stands_serves_again() {
    for is_in_time in [true, false] {
        let (fixture, files) = held();
        let server = Server::of(&fixture, &files, Clock::Synchronized);
        server.release("r1", &server.ask()).unwrap();
        let serial = server.serves().unwrap();
        drop(server);
        hold(&fixture.dir, APEX);
        let mut server = Server::of(&fixture, &files, Clock::Synchronized);
        if !is_in_time {
            let wall = NOW + 100 * DAY;
            let (dir, clock) = clock_with(u64::try_from(wall).unwrap(), Clock::Synchronized);
            server.manager.signing_clock = Arc::new(clock).into();
            server._clock = dir;
            server.manager.set_wall_clock_for_tests(|| NOW + 100 * DAY);
        }
        assert!(server.serves().is_err());
        server.release("r2", &server.ask()).unwrap();
        let expected = if is_in_time { serial } else { serial + 1 };
        assert_eq!(server.serves(), Ok(expected), "{is_in_time}");
        assert_eq!(fixture.serial(), expected);
        assert_eq!(fixture.files(), (true, false));
        assert_eq!(server.facts("r2"), (false, false));
    }
}

/// The hold does not end on a pointer that a power cut can take back, also where the version is the one
/// of the row. The override fails, and the hold, the served key and the row stay with no receipt.
/// Break: the pointer is made durable for a new version alone.
#[test]
fn a_hold_does_not_end_on_a_pointer_that_can_go_back() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    server.release("r1", &server.ask()).unwrap();
    drop(server);
    hold(&fixture.dir, APEX);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let served = || {
        let held = server.manager.witness_lock();
        held.as_ref().unwrap().protected().served(&name(APEX))
    };
    let before = (served(), fixture.serial(), fixture.files());
    let ask = server.ask();
    fail_pointer_sync_for_tests(true);
    let says = server.release("r2", &ask);
    fail_pointer_sync_for_tests(false);
    assert!(
        matches!(says, Err(OverrideError::Failed { .. })),
        "{says:?}"
    );
    assert_eq!(server.state("r2"), Some(AuditState::Failed));
    assert_eq!(server.facts("r2"), (true, false));
    assert_eq!((served(), fixture.serial(), fixture.files()), before);
    assert!(server.serves().is_err());
    assert!(!server.owes());

    server.release("r3", &server.ask()).unwrap();
    assert_eq!(server.serves(), Ok(before.1));
}

/// With the server stopped, the version of the row ends the hold with no signature, and the next start
/// serves it. A clock in doubt, one that steps while the audit row is written, a pointer that can go
/// back and a version that ended each refuse.
/// Breaks: the clock is not asked. The pointer is not synced. The next start makes another version. The
/// time of the version is not asked at the act. The last look at the clock gets no first reading.
#[test]
fn a_stopped_server_ends_a_hold_with_the_version_of_the_row() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    server.release("r1", &server.ask()).unwrap();
    let serial = server.serves().unwrap();
    drop(server);
    hold(&fixture.dir, APEX);

    let root = roots_of(&fixture.dir).state.path;
    let of = |wall: i64| {
        let wall = std::time::UNIX_EPOCH + std::time::Duration::from_secs(wall as u64);
        zone_store::zone_clock::Reading::new(wall, std::time::Duration::from_secs(9_000))
    };
    zone_store::zone_clock::resume_stopped(&root, of(NOW + 60), Clock::Synchronized).unwrap();
    let files = files.clone();
    let manager = ConfigManager::open(&roots_of(&fixture.dir)).unwrap();
    let manager = crate::command::with_key_files(manager, move || Ok(Box::new(files.clone())));
    manager.set_wall_clock_for_tests(|| NOW + 120);
    let server = Server {
        manager,
        live: Arc::new(Live::starting()),
        _clock: tempfile::tempdir().unwrap(),
    };
    let act = |by: &str, ask: &AskId, wall: i64, gate: Clock| {
        let clock = || (Sample::Coherent(of(wall)), gate);
        let stopped = server.manager.stopped();
        stopped.release_hold(
            &command(by),
            ("a", &Acting::socket("a")),
            &name(APEX),
            ask,
            &clock,
        )
    };
    for (wall, gate, says) in [
        (
            NOW - 3_600,
            Clock::Synchronized,
            "the zone clock is in doubt: the wall clock was before the time of aging.clock at the \
             start. Look at the clock of the host, then run `tadoru zone clock resume`, and ask again",
        ),
        (
            NOW + 120,
            Clock::Wrong,
            "the wall clock reads earlier than this build. Set the clock of the host, then run `tadoru \
             zone clock resume`, and ask again",
        ),
    ] {
        let refused = act("r2", &server.ask(), wall, gate);
        assert_eq!(refused, Err(OverrideError::Refused(says.to_owned())));
    }
    let ask = server.ask();
    server.manager.set_wall_clock_for_tests(|| NOW + 100 * DAY);
    let ended = act("r2", &ask, NOW + 100 * DAY, Clock::Synchronized);
    assert_eq!(ended, Err(OverrideError::Changed));
    server.manager.set_wall_clock_for_tests(|| NOW + 120);
    assert_eq!(server.release("r2", &server.ask()), Err(clockless()));
    assert_eq!(server.state("r2"), None);
    assert!(server.manager.protected().is_held(&name(APEX)));

    fail_pointer_sync_for_tests(true);
    let failed = act("r2", &server.ask(), NOW + 120, Clock::Assumed);
    fail_pointer_sync_for_tests(false);
    assert!(
        matches!(failed, Err(OverrideError::Failed { .. })),
        "{failed:?}"
    );
    assert_eq!(server.facts("r2"), (true, false));

    let ask = server.ask();
    let steps_back = || {
        let is_written = server.state("r4").is_some();
        let wall = NOW + if is_written { 120 } else { 720 };
        (Sample::Coherent(of(wall)), Clock::Assumed)
    };
    let stepped = server.manager.stopped().release_hold(
        &command("r4"),
        ("a", &Acting::socket("a")),
        &name(APEX),
        &ask,
        &steps_back,
    );
    assert!(
        matches!(&stepped, Err(OverrideError::Failed { problem, .. })
            if problem.starts_with("the wall clock stepped while the command ran")),
        "{stepped:?}"
    );
    assert_eq!(server.state("r4"), Some(AuditState::Failed));
    assert_eq!(server.facts("r4"), (true, false));

    let ask = server.ask();
    let answer = act("r3", &ask, NOW + 120, Clock::Assumed).unwrap();
    assert!(answer.ends_with(&serial.to_string()), "{answer}");
    assert_eq!(act("r3", &ask, NOW + 120, Clock::Assumed), Ok(answer));
    assert_eq!(server.state("r3"), Some(AuditState::Applied));
    assert_eq!(
        (server.facts("r3"), fixture.serial()),
        ((false, false), serial)
    );
    drop(server);
    let (_manager, live) = fixture.start().unwrap();
    assert_eq!(answers(&live, APEX), "serves");
    assert_eq!((fixture.serial(), fixture.files()), (serial, (true, false)));
}

fn clockless() -> OverrideError {
    not_done(End::Refused(NotRenewed::ClockStopped))
}

/// Where an override failed and the ledger does not take that end, the answer is no end, and the log has
/// the cause. A later pass ends the row, and each repeat then gets the words of the row.
/// Break: the answer is the cause, which the row does not keep.
#[test]
fn a_failure_that_the_row_does_not_say_is_no_end() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    server.release("r1", &server.ask()).unwrap();
    drop(server);
    hold(&fixture.dir, APEX);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ledger = |sql: &str| {
        let file = roots_of(&fixture.dir).state.path.join(state::STATE_FILE);
        let ledger = rusqlite::Connection::open(file).unwrap();
        ledger.execute_batch(sql).unwrap();
    };
    let ask = server.ask();
    ledger(
        "CREATE TRIGGER no_end BEFORE UPDATE OF state ON signing_overrides
         BEGIN SELECT RAISE(ABORT, 'no room for the end'); END",
    );
    fail_pointer_sync_for_tests(true);
    let mut says = None;
    let logs = crate::testing::logged(|| says = Some(server.release("r2", &ask)));
    fail_pointer_sync_for_tests(false);
    assert!(
        matches!(says, Some(Err(OverrideError::NotSettled(_)))),
        "{says:?}"
    );
    assert!(logs.contains("was not carried out"), "{logs}");
    assert!(logs.contains("no room for the end"), "{logs}");
    assert_eq!(server.state("r2"), Some(AuditState::Received));
    assert_eq!(server.facts("r2"), (true, false));

    ledger("DROP TRIGGER no_end");
    server.manager.settle_signing(UnixSeconds::new(NOW + 61));
    assert_eq!(server.state("r2"), Some(AuditState::Failed));
    let row = server.manager.control.signing_override(&command("r2"));
    let stored = OverrideError::Failed {
        command: command("r2"),
        problem: row.unwrap().unwrap().result.unwrap(),
    };
    for _ in 0..2 {
        assert_eq!(server.release("r2", &ask), Err(stored.clone()));
    }
    server.release("r3", &server.ask()).unwrap();
}

/// A request sent again while the first one signs with no lock hears that it still runs, and gets the
/// first answer after it. One of another person hears that the command is not its own. A panic leaves
/// no override that runs.
/// Breaks: a running override is not kept. It stays after the panic. The actor is not compared.
#[test]
fn a_request_sent_again_during_the_run_is_not_settled() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    hooks::set_budget(Some(TurnBudget::NOTHING));
    hooks::before_each_run(|_| panic!("the run"));
    let run = std::panic::AssertUnwindSafe(|| server.release("r1", &ask));
    assert!(std::panic::catch_unwind(run).is_err());
    // The panic took the hook with its budget.
    hooks::set_budget(Some(TurnBudget::NOTHING));

    let ask = server.ask();
    let heard = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let hears = std::rc::Rc::clone(&heard);
    hooks::before_each_run(move |manager| {
        for actor in ["a", "b"] {
            let says = manager.release_hold(&NewRelease {
                command: &command("r1"),
                actor,
                by: &Acting::socket(actor),
                authority: &Authority::Socket,
                apex: &name(APEX),
                ask: &ask,
                teller: Teller::Server,
                rests: None,
            });
            hears.borrow_mut().push(says);
        }
    });
    let answer = server.release("r1", &ask);
    hooks::clear();
    let runs = OverrideError::NotSettled(String::from("the override r1 still runs"));
    let other = OverrideError::OtherCommand(command("r1"));
    assert_eq!(*heard.borrow(), [Err(runs), Err(other)]);
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(server.release("r1", &ask), answer);
}

/// What is refused before the first write leaves no row and no file, keeps the hold, and the log has
/// the zone and the reason. A second try needs a new preview.
/// Breaks: the audit row comes before the clock. The check across the files comes after the hold ended.
#[test]
fn a_refusal_before_the_first_write_leaves_no_row() {
    for case in ["clock", "forward"] {
        let (fixture, files) = held();
        if case == "forward" {
            offline(&fixture.dir, NOW + 3, |manager| {
                let text = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
                generation_of_files(manager, "forward", replace("server.toml", text), NOW + 3);
            });
        }
        let gate = match case {
            "clock" => Clock::Unconfirmed,
            _ => Clock::Synchronized,
        };
        let server = Server::of(&fixture, &files, gate);
        let before = (fixture.serial(), fixture.files());
        let ask = server.ask();
        let mut refused = None;
        let logs = crate::testing::logged(|| refused = Some(server.release("r1", &ask)));
        let refused = refused.unwrap();
        assert!(
            matches!(refused, Err(OverrideError::Refused(_))),
            "{case}: {refused:?}"
        );
        assert!(logs.contains("was not ended"), "{logs}");
        assert!(logs.contains(APEX), "{logs}");
        assert_eq!(server.state("r1"), None, "{case}");
        assert_eq!(server.facts("r1"), (true, false), "{case}");
        assert_eq!((fixture.serial(), fixture.files()), before, "{case}");
        assert!(server.serves().is_err());
        assert_eq!(server.release("r1", &ask), Err(OverrideError::Changed));
    }
}

/// A write of the witness that failed can have ended the hold or not. The clients keep the stop, no
/// other step of the zone starts, and the next look at the store ends both the same way as a restart:
/// by the receipt. The write is never done again.
/// Breaks: the version is published at once. A failed write counts as one that wrote nothing. The try
/// writes the end of the hold again. The file of the version stays.
#[test]
fn an_end_that_is_not_known_is_proven_first() {
    for landed in [true, false] {
        for by in ["settle", "restart"] {
            let (fixture, files) = held();
            let mut server = Server::of(&fixture, &files, Clock::Synchronized);
            let before = fixture.serial();
            let ask = server.ask();
            server.store(|store| match landed {
                true => store.fail_next_write_after_commit(),
                false => store.fail_next_write(),
            });
            let says = server.release("r1", &ask);
            assert!(
                matches!(says, Err(OverrideError::NotSettled(_))),
                "{landed}, {by}: {says:?}"
            );
            assert!(server.serves().is_err());
            assert!(server.owes());
            assert_eq!(server.state("r1"), Some(AuditState::Received));
            let again = server.manager.zones().signing();
            let again = again.preview_override("a", &name(APEX));
            assert!(
                matches!(again, Err(OverrideError::NotSettled(_))),
                "{again:?}"
            );

            match by {
                "settle" => assert!(server.manager.zones().settle_signed_versions().is_empty()),
                _ => {
                    drop(server);
                    server = Server::of(&fixture, &files, Clock::Synchronized);
                }
            }
            assert!(!server.owes());
            let state = match landed {
                true => AuditState::Applied,
                false => AuditState::Failed,
            };
            assert_eq!(server.state("r1"), Some(state), "{landed}, {by}");
            if let Err(OverrideError::Failed { problem, .. }) = server.release("r1", &ask) {
                assert!(
                    problem.contains(APEX) && problem.contains("log"),
                    "{problem}"
                );
            }
            assert_eq!(server.facts("r1"), (!landed, false), "{landed}, {by}");
            assert_eq!(server.serves().is_ok(), landed, "{landed}, {by}");
            assert_eq!(fixture.serial() > before, landed, "{landed}, {by}");
            assert_eq!(fixture.files(), (landed, false), "{landed}, {by}");
        }
    }
}

/// The hold ended, and the row cannot be proven for the publication. The answer says so, the zone waits
/// with its stop, and a later try publishes the version and ends the audit row. A restart does the same.
/// Break: the audit row is applied before the clients have the version.
#[test]
fn a_publication_that_fails_is_tried_again() {
    for by in ["settle", "restart"] {
        let (fixture, files) = held();
        let mut server = Server::of(&fixture, &files, Clock::Synchronized);
        let ask = server.ask();
        hooks::after_the_hold(|| fail_pointer_sync_for_tests(true));
        let says = server.release("r1", &ask);
        assert!(
            matches!(says, Err(OverrideError::NotSettled(_))),
            "{by}: {says:?}"
        );
        assert!(server.serves().is_err());
        assert_eq!(server.state("r1"), Some(AuditState::Received));
        assert_eq!(server.facts("r1"), (false, true));
        fail_pointer_sync_for_tests(false);
        match by {
            "settle" => assert!(server.manager.zones().settle_signed_versions().is_empty()),
            _ => {
                drop(server);
                server = Server::of(&fixture, &files, Clock::Synchronized);
            }
        }
        assert_eq!(server.serves(), Ok(fixture.serial()), "{by}");
        assert_eq!(server.state("r1"), Some(AuditState::Applied), "{by}");
        assert_eq!(server.facts("r1"), (false, false), "{by}");
        assert!(!server.owes());
    }
}

/// Freeze the zone, with `name` as the key of the request.
fn freeze(server: &Server, name: &str) -> Result<Freeze, CommandError> {
    let by = (
        crate::command::tests::by_hand(),
        Authority::Socket,
        Acting::server(),
    );
    let zones = server.manager.zones();
    zones.freeze_keyed(&id(), command(name), by, UnixSeconds::new(NOW + 70))
}

/// The end of a hold is open, and the disk still fails. A freeze of the zone then names its command
/// and keeps no key. Once the disk works, the same freeze first ends the open work, so the zone serves
/// signed and is frozen.
/// Breaks: the freeze takes the place of the open work. The refusal does not name the command.
#[test]
fn a_freeze_waits_for_the_end_of_a_hold() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    hooks::after_the_hold(|| fail_pointer_sync_for_tests(true));
    let says = server.release("r1", &ask);
    assert!(
        matches!(says, Err(OverrideError::NotSettled(_))),
        "{says:?}"
    );
    let refused = freeze(&server, "f1");
    assert!(
        matches!(&refused, Err(CommandError::NotSettled { command: by }) if *by == command("r1")),
        "{refused:?}"
    );
    assert!(server.owes());
    assert_eq!(server.manager.control.get(&command("f1")).unwrap(), None);
    assert_eq!(server.state("r1"), Some(AuditState::Received));

    fail_pointer_sync_for_tests(false);
    let made = freeze(&server, "f1");
    assert!(matches!(made, Ok(Freeze::Made(_))), "{made:?}");
    assert_eq!(server.state("r1"), Some(AuditState::Applied));
    assert_eq!(server.serves(), Ok(fixture.serial()));
    assert!(server.is_frozen() && !server.owes());
}

/// Nobody knows whether the frame of a freeze is on the disk. The end of the hold is then refused and
/// leaves no row, also for a person who saw the zone before the freeze. The frame stays the open work.
/// Once it is taken back, a new answer ends the hold, and the zone is not frozen.
/// Break: the end of a hold does not ask for the open work, so it takes the place of the freeze.
#[test]
fn the_end_of_a_hold_waits_for_a_freeze() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    FAIL_NEXT_SYNC.set(true);
    RETRACT_FAILS_AT.set(Some(0));
    assert!(freeze(&server, "f1").is_err());
    assert!(server.owes());
    let state = |name: &str| {
        let row = server.manager.control.get(&command(name)).unwrap();
        row.map(|row| row.state)
    };
    assert_eq!(state("f1"), Some(CommandState::Received));

    let says = server.release("r1", &ask);
    assert!(
        matches!(says, Err(OverrideError::NotSettled(_))),
        "{says:?}"
    );
    let signing = server.manager.zones().signing();
    let shown = signing.preview_override("a", &name(APEX));
    assert!(
        matches!(shown, Err(OverrideError::NotSettled(_))),
        "{shown:?}"
    );
    assert_eq!(server.state("r1"), None);
    assert_eq!(server.facts("r1"), (true, false));

    RETRACT_FAILS_AT.set(None);
    signing.settle_open(UnixSeconds::new(NOW + 71));
    assert!(!server.owes());
    assert_eq!(state("f1"), Some(CommandState::Failed));
    let done = server.release("r2", &server.ask());
    assert!(done.is_ok(), "{done:?}");
    assert_eq!(server.serves(), Ok(fixture.serial()));
    assert!(!server.is_frozen());
}

/// Write that a save ended the signing of the zone and that its key file `key` stayed in place.
fn ended_with(fixture: &Fixture, key: KeyFileId) {
    let file = state_root(&fixture.dir).join(state::STATE_FILE);
    let store = rusqlite::Connection::open(file).unwrap();
    let decision =
        "INSERT INTO signing_decisions (command, kind, revision, decided_at, result, ended_at)
         VALUES ('leave', 'generation', 1, 1, 'applied', 2)";
    assert_eq!(store.execute(decision, []).unwrap(), 1);
    let target = "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold,
             key_before, cleanup, key_note, state)
         VALUES ('leave', ?1, ?2, ?3, 'stays', 'end', 0, ?4, 'stays', 'its name is taken', 'done')";
    let own = (apex_key(&name(APEX)), APEX, id().to_string(), key.octets());
    assert_eq!(store.execute(target, own).unwrap(), 1);
}

/// The key file of an ended signing signs nothing again, so it closes `--serve`, and the reason names
/// the change of keys that retires the file. That is so with the server stopped too. An answer from
/// before the end is not taken. `--leave` stays open while the server runs, and another key file opens `--serve` again.
/// Breaks: the key file in place is read with no question. The act takes an answer from before the end.
/// A stopped server finds no record, or fails because it holds no witness.
#[test]
fn a_hold_does_not_end_with_the_key_of_an_ended_signing() {
    let (fixture, files) = held();
    let (octets, identity) = key(APEX);
    files.put(&id(), &octets);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let before = fixture.serial();
    let ask = server.ask();
    ended_with(&fixture, identity);
    reload(&server.manager);
    assert_eq!(server.release("r1", &ask), Err(OverrideError::Changed));
    assert_eq!(server.state("r1"), None);
    assert!(server.serves().is_err());

    assert_eq!(fixture.serial(), before);
    let is_closed = |manager: &ConfigManager, case: &str| {
        let shown = manager.zones().signing().preview_override("a", &name(APEX));
        for (way, offered) in &shown.unwrap().ways {
            match (way, offered) {
                (OverrideWay::Serve, OfferedWay::Closed { reason }) => {
                    let ended = reason.contains("the one of a signing that ended");
                    let new_key = "`tadoru zone signing on example-test --new-key`";
                    assert!(ended && reason.contains(new_key), "{case}: {reason}");
                }
                (OverrideWay::Leave, OfferedWay::Closed { reason })
                    if case.starts_with("stopped") && reason.contains("Start the server first") => {
                }
                (OverrideWay::Leave, OfferedWay::Closed { reason })
                | (OverrideWay::Serve, OfferedWay::Open { words: reason, .. }) => {
                    panic!("{case}, {way:?}: {reason}")
                }
                _ => {}
            }
        }
    };
    is_closed(&server.manager, "running");
    drop(server);
    let own = files.clone();
    let stopped = ConfigManager::open(&roots_of(&fixture.dir)).unwrap();
    let stopped = crate::command::with_key_files(stopped, move || Ok(Box::new(own.clone())));
    stopped.set_wall_clock_for_tests(|| NOW + 120);
    is_closed(&stopped, "stopped");
    stopped.hold_witness_stopped().unwrap();
    is_closed(&stopped, "stopped, with the witness held");
    drop(stopped);

    let server = Server::of(&fixture, &files, Clock::Synchronized);
    is_closed(&server.manager, "after a start");
    files.put(&id(), &key(APEX).0);
    server.release("r2", &server.ask()).unwrap();
    assert_eq!(server.serves(), Ok(fixture.serial()));
}

/// The version is lost after the hold ended. The zone then waits for its signature and is not held, the
/// audit row is applied, and a renewal goes past the lost version.
/// Break: the loss keeps the stop of the hold.
#[test]
fn a_version_that_is_lost_asks_for_a_renewal() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    let next = fixture.path(Which::Next);
    hooks::after_the_hold(move || std::fs::remove_file(&next).unwrap());
    let answer = server.release("r1", &ask).unwrap();
    assert_eq!(
        server.serves(),
        Err(String::from(Zone::WAITS_FOR_SIGNATURE))
    );
    let lost = fixture.serial();
    // It says what the receipt proves, because no client gets this version.
    let says = format!("the hold ended with the signed version of the serial {lost}");
    assert_eq!(answer, says);
    assert_eq!(server.state("r1"), Some(AuditState::Applied));
    assert_eq!(server.manager.zones().settle_signed_versions(), [id()]);
    let clock = server.manager.signing_clock.get().unwrap();
    let _ = server.manager.zones().renew_signatures(&id(), clock);
    assert_eq!(server.serves(), Ok(lost + 1));
    drop(server);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    assert_eq!(server.release("r1", &ask), Ok(says));
}

/// A renewal deletes a file of the end of a hold only where nothing names it: an end with no known
/// result, a decision that is not at its end, and the row each keep it.
/// Breaks: the file goes before the open work is settled. A renewal starts beside a decision. The row
/// is not asked.
#[test]
fn a_renewal_keeps_the_file_of_an_end_that_something_names() {
    for named_by in ["nothing", "an end", "a decision", "the row"] {
        let (fixture, files) = held();
        let server = Server::of(&fixture, &files, Clock::Synchronized);
        let ask = server.ask();
        match named_by {
            "an end" => {
                server.store(state::SerialWitness::fail_next_write_after_commit);
                server.release("r1", &ask).unwrap_err();
                fail_pointer_sync_for_tests(true);
            }
            "the row" => {
                BEFORE_SETTLE.set(Some(Box::new(|| Some(SettleError::NoSafeReplace))));
                server.release("r1", &ask).unwrap();
                let applying = server.manager.hold_plain();
                applying.locked().owe(&id(), None);
            }
            _ => {
                server.release("r1", &ask).unwrap();
                fixture.prepare(1, Change::Release { audit: [9; 16] });
            }
        }
        if named_by == "a decision" {
            let applying = server.manager.hold_plain();
            let owner = applying.locked().owner();
            owner.put(&command("k1"), Some(State::Result));
        }
        assert!(fixture.files().1, "{named_by}");
        let octets = fixture.octets();
        let clock = server.manager.signing_clock.get().unwrap();
        let renewed = server.manager.zones().renew_signatures(&id(), clock);
        fail_pointer_sync_for_tests(false);
        match named_by {
            "nothing" => assert_eq!(fixture.octets(), [octets[0].clone(), None]),
            // It took its name.
            "the row" => assert_eq!(fixture.octets(), [octets[1].clone(), None]),
            _ => {
                assert!(
                    matches!(renewed, crate::command::Renewed::Waits(_)),
                    "{named_by}: {renewed:?}"
                );
                assert_eq!(fixture.octets(), octets, "{named_by}");
            }
        }
    }
}

/// The act looks at the records again and takes no proof from the preview: another directory in the
/// place of the zone, a journal that changes, and another hold each end it with no row. The same holds
/// for a change while the version is signed with no lock.
/// Breaks: the records are not read again. The marks are not compared. A later turn takes what the
/// first one saw.
#[test]
fn an_act_on_other_records_is_refused() {
    for in_a_run in [false, true] {
        for case in ["directory", "journal", "hold"] {
            let (fixture, files) = held();
            let server = Server::of(&fixture, &files, Clock::Synchronized);
            let ask = server.ask();
            let zone = fixture.root().join("zones/example-test");
            let dir = fixture.dir.path().to_owned();
            let change = move || match case {
                "directory" => {
                    std::fs::rename(&zone, zone.with_file_name("aside")).unwrap();
                    std::fs::create_dir(&zone).unwrap();
                }
                "journal" => {
                    let journal = zone.join("updates.jnl");
                    let octets = std::fs::read(&journal).unwrap();
                    std::fs::remove_file(&journal).unwrap();
                    std::fs::write(&journal, octets).unwrap();
                }
                _ => {
                    let file = dir.join("state").join(state::STATE_FILE);
                    let connection = rusqlite::Connection::open(file).unwrap();
                    let sql = "UPDATE signing_holds SET since = 2";
                    connection.execute(sql, []).unwrap();
                }
            };
            match in_a_run {
                false => change(),
                true => {
                    hooks::set_budget(Some(TurnBudget::RENEWAL));
                    let mut change = Some(change);
                    hooks::before_each_run(move |manager| {
                        if let Some(change) = change.take() {
                            change();
                            if case == "hold" {
                                reload(manager);
                            }
                        }
                    });
                }
            }
            if case == "hold" && !in_a_run {
                reload(&server.manager);
            }
            let says = server.release("r1", &ask);
            hooks::clear();
            assert_eq!(says, Err(OverrideError::Changed), "{case}, {in_a_run}");
            assert_eq!(server.state("r1"), None, "{case}, {in_a_run}");
            assert!(server.serves().is_err());
        }
    }
}

/// Records that change while the act reads them are refused by the marks after the read, and records
/// that are not the ones that the person saw by their digest, also where no mark says so.
/// Breaks: the marks after the read are not compared. The digest is not compared.
#[test]
fn records_that_the_person_did_not_see_are_refused() {
    for case in ["during", "digest"] {
        let (fixture, files) = held();
        let server = Server::of(&fixture, &files, Clock::Synchronized);
        let mut ask = server.ask();
        if case == "during" {
            let journal = fixture.root().join("zones/example-test/updates.jnl");
            let hook = move || {
                let octets = std::fs::read(&journal).unwrap();
                std::fs::remove_file(&journal).unwrap();
                std::fs::write(&journal, octets).unwrap();
                false
            };
            RECORDS_READ.set(Some(Box::new(hook)));
        } else {
            let applying = server.manager.hold_plain();
            let asks = applying.locked().override_asks();
            let now = std::time::Instant::now();
            let mut kept = asks.take(&ask, now).unwrap();
            let Found::Read(digest) = &mut kept.found else {
                panic!("the records were not read");
            };
            digest[0] ^= 1;
            ask = asks.keep(kept, now);
        }
        let says = server.release("r1", &ask);
        RECORDS_READ.set(None);
        assert_eq!(says, Err(OverrideError::Changed), "{case}");
        assert_eq!(server.state("r1"), None, "{case}");
        assert_eq!(server.facts("r1"), (true, false), "{case}");
    }
}

/// A version that is signed with no lock serves as one of the turn does. No digest and no difference
/// of a whole zone is made under the lock.
/// Breaks: the last turn does not find the run, or the digest. The publication drops the difference of
/// the run.
#[test]
fn a_large_zone_is_signed_with_no_lock() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    // It goes before the run, and that is no change of what the person saw.
    fixture.prepare(1, Change::Release { audit: [9; 16] });
    let ask = server.ask();
    hooks::set_budget(Some(TurnBudget::NOTHING));
    let runs = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = std::rc::Rc::clone(&runs);
    hooks::before_each_run(move |_| count.set(count.get() + 1));
    let _ = hooks::take_digests();
    let says = server.release("r1", &ask);
    hooks::clear();
    says.unwrap();
    assert_eq!(runs.get(), 1);
    assert_eq!(hooks::take_digests(), 0);
    assert_eq!(server.serves(), Ok(fixture.serial()));
    assert_eq!(fixture.files(), (true, false));
}

/// A hold that no row of the store says is in memory alone, and only beside lost facts. So the preview
/// and the act refuse it, and neither needs a write that ends such a hold.
/// Break: the preview takes a name while the facts are lost.
#[test]
fn a_hold_in_memory_alone_stands_beside_lost_facts() {
    let fixture = Fixture::new();
    let (server, live) = fixture.start().unwrap();
    let zones = live.snapshot().zones.clone();
    let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
    drop(server);
    let manager = ConfigManager::open(&roots_of(&fixture.dir)).unwrap();
    let store = state::testing::witness(&fixture.root()).unwrap();
    let mut rows = store.read_all().unwrap().signing;
    assert!(
        !manager
            .protected_at_next_start(&rows, zone)
            .is_held(zone.apex())
    );
    rows.lost = Some(UnixSeconds::new(NOW));
    let names = manager.protected_at_next_start(&rows, zone);
    assert!(names.is_held(zone.apex()));
    assert_eq!(names.hold(zone.apex()), None);
    assert!(!names.knows_each_name());

    let sql = "UPDATE store SET signing_lost = 1";
    let file = fixture.root().join(state::STATE_FILE);
    let connection = rusqlite::Connection::open(file).unwrap();
    assert_eq!(connection.execute(sql, []).unwrap(), 1);
    let shown = manager.zones().signing();
    let shown = shown.preview_override("a", &name(APEX));
    assert_eq!(shown, Err(OverrideError::Lost));
}

/// A command of another person, of another name or of another kind gets no answer of this one, and it
/// uses nothing up.
/// Breaks: the actor is not compared. The rows of the other commands are not asked.
#[test]
fn a_command_belongs_to_one_override() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    let used = OverrideError::OtherCommand(command("policy"));
    assert_eq!(server.release("policy", &ask), Err(used));
    server.release("r1", &ask).unwrap();
    for (actor, apex) in [("b", APEX), ("a", "other.test")] {
        let says = server.manager.release_hold(&NewRelease {
            command: &command("r1"),
            actor,
            by: &Acting::socket(actor),
            authority: &Authority::Socket,
            apex: &name(apex),
            ask: &ask,
            teller: Teller::Server,
            rests: None,
        });
        assert_eq!(says, Err(OverrideError::OtherCommand(command("r1"))));
    }
}

/// An account ends the hold with its last word of a day, and a repeat of it gets its answer. An account at the
/// bound changes nothing and has no row of that. The words about a rollover are not in its way, and neither the
/// socket nor the server has the bound.
/// Breaks: the end of a hold has no bound. A word about a rollover counts too. The socket has the bound. The
/// bound is asked before the stored answer.
#[test]
fn an_account_has_a_bound_of_ends_of_a_hold() {
    let account = || Authority::Account {
        rights: tadoru_core::rights::Rights::of_role(tadoru_core::account::Role::Admin),
        word: tadoru_core::rights::Word::Role,
        read: std::time::Instant::now(),
    };
    for (before, authority, ends) in [
        (199, account(), true),
        (200, account(), false),
        (200, Authority::Socket, true),
        (200, Authority::Server, true),
    ] {
        let case = format!("{before} {authority:?}");
        let (fixture, files) = held();
        let server = Server::of(&fixture, &files, Clock::Synchronized);
        let apex = name(APEX);
        says(&server.manager, (&apex, "a", OverrideWay::Leave), before);
        says(&server.manager, (&apex, "a", OverrideWay::Finish), 1);
        let ask = server.ask();
        let release = || {
            server.manager.release_hold(&NewRelease {
                command: &command("r1"),
                actor: "a",
                by: &Acting::socket("a"),
                authority: &authority,
                apex: &apex,
                ask: &ask,
                teller: Teller::Server,
                rests: None,
            })
        };
        let done = release();
        assert_eq!(server.facts("r1").0, !ends, "{case}: {done:?}");
        if ends {
            assert_eq!(release(), done, "{case}");
            continue;
        }
        let refused = done.unwrap_err();
        let OverrideError::TooMany { next, .. } = &refused else {
            panic!("{case}: {refused:?}");
        };
        is_refused(&server.manager, *next, &refused.to_string(), "override");
        assert_eq!(server.state("r1"), None);
        assert!(server.serves().is_err());
    }
}

/// An override that a restore ended as unknown gives that answer to a repeat, each time, and does not
/// act. A new preview goes on from there.
/// Break: a repeat hears that the override is not at its end, so it asks again without an end.
#[test]
fn a_repeat_of_an_override_with_an_unknown_end_says_so() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    let key = apex_key(&name(APEX));
    let new = NewOverride {
        audit: [1; 16],
        command: &command("r1"),
        apex: &key,
        asked: OverrideWay::Serve,
        actor: "a",
        by: &Acting::socket("a"),
        shown: "",
        said: "",
    };
    let control = &server.manager.control;
    let now = UnixSeconds::new(NOW + 60);
    control.record_override(&new, now).unwrap();
    let runs = OverrideError::NotSettled(String::from("the override r1"));
    assert_eq!(server.release("r1", &ask), Err(runs));
    control
        .end_override(&new, OverrideEnd::Unknown, now)
        .unwrap();
    for _ in 0..2 {
        let says = server.release("r1", &ask);
        assert_eq!(says, Err(OverrideError::NotKnown(command("r1"))));
    }
    assert!(server.serves().is_err());
    server.release("r2", &server.ask()).unwrap();
    assert_eq!(server.serves(), Ok(fixture.serial()));
}

/// The same request sent again acts once, also where the first answer got lost and the server started
/// again: the audit has the answer. An answer to a preview that no request used is gone after a start,
/// so the request is refused and the hold stands.
/// Breaks: a repeat is a new override. A start takes an answer that it does not know.
#[test]
fn a_request_sent_again_after_a_start_does_not_act_again() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    drop(server);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let by = format!("api:override:{ask}");
    let before = (fixture.serial(), fixture.files());
    assert_eq!(server.release(&by, &ask), Err(OverrideError::Changed));
    assert_eq!(server.facts(&by), (true, false));
    assert_eq!((fixture.serial(), fixture.files()), before);
    assert_eq!(server.state(&by), None);

    let ask = server.ask();
    let by = format!("api:override:{ask}");
    let answer = server.release(&by, &ask).unwrap();
    let after = (server.serves(), fixture.serial(), fixture.files());
    assert_eq!(server.release(&by, &ask), Ok(answer.clone()));
    drop(server);
    // The name is held again, so an act would end this hold.
    hold(&fixture.dir, APEX);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    assert_eq!(server.release(&by, &ask), Ok(answer));
    assert_eq!(server.facts(&by), (true, false));
    assert_eq!((fixture.serial(), fixture.files()), (after.1, after.2));
    assert_eq!(after.0, Ok(after.1));
}

/// The clean-up of the audit took who asked out of the row. The same request sent again then gets no answer
/// of before, and it does not act: the name is held again, and the hold stands.
/// Break: a cleared row counts as no row, so the request is a new override.
#[test]
fn a_request_whose_row_was_cleared_does_not_act_again() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ask = server.ask();
    let by = format!("api:override:{ask}");
    server.release(&by, &ask).unwrap();
    drop(server);
    hold(&fixture.dir, APEX);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let ledger = &server.manager.control;
    let (mut clock, start) = (state::AuditClock::default(), std::time::Instant::now());
    let mut cleared = 0;
    for days in [40, 42] {
        // The clock has to be steady for a day first.
        let ran = u64::try_from(days * DAY).unwrap();
        let at = start + std::time::Duration::from_secs(ran);
        let now = UnixSeconds::new(NOW + days * DAY);
        cleared += ledger
            .clean_audit(&mut clock, (now, at), 30, &[])
            .unwrap()
            .cleared;
    }
    assert!(cleared > 0);
    let given = ledger.override_given(&command(&by)).unwrap().unwrap();
    assert_eq!(given.id, None);

    let before = (fixture.serial(), fixture.files());
    for ask in [ask, server.ask()] {
        let again = server.release(&by, &ask);
        assert!(
            matches!(again, Err(OverrideError::OtherCommand(_))),
            "{again:?}"
        );
    }
    assert_eq!(server.facts(&by), (true, false));
    assert_eq!((fixture.serial(), fixture.files()), before);
    assert_eq!(server.state(&by), Some(AuditState::Applied));
}

/// No text of the preview, of the answer, of the audit row and of the log has a piece of the private
/// key, also where the log keeps each information.
/// Break: a refusal or the preview writes the key file.
#[test]
fn no_text_of_an_override_has_the_private_key() {
    let (fixture, _) = held();
    let files = Files::new();
    let octets = key(APEX).0;
    files.put(&id(), &octets);
    let file = String::from_utf8(octets).unwrap();
    // The private octets of a P-256 key come first in its encoding, and the public ones after them.
    let is_base64 = |text: char| text.is_ascii_alphanumeric() || "+/=".contains(text);
    let mut words = file.split(|text: char| !is_base64(text));
    let private = words.find(|word| word.len() > 120).unwrap()[48..88].to_owned();
    let pieces: Vec<_> = private.as_bytes().windows(8).collect();

    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let mut said = String::new();
    let logs = crate::testing::informed(|| {
        let shown = server.manager.zones().signing();
        let shown = shown.preview_override("a", &name(APEX)).unwrap();
        let unknown = server.release("r0", &AskId::from_text(&"0".repeat(32)).unwrap());
        let done = server.release("r1", &server.ask());
        let row = server.manager.control.signing_override(&command("r1"));
        said = format!("{shown:?} {unknown:?} {done:?} {:?}", row.unwrap().unwrap());
    });
    assert!(said.contains("Applied"), "{said}");
    for text in [&said, &logs] {
        let octets = text.as_bytes();
        let has = octets.windows(8).any(|window| pieces.contains(&window));
        assert!(!has, "a piece of the private key is in a text");
    }
}

/// An update of a held zone fails. After the end of the hold the zone takes one, also where the clients
/// did not have the version yet: the update ends that step first. A start then has the update. A save of
/// the zone that finds the step still open names the override.
/// Breaks: the save names no command. An open end is no work that an update settles. The version of the act counts as one whose
/// journal is not known.
#[test]
fn a_zone_takes_updates_after_its_hold() {
    use crate::command::journal::updates::UpdateDone;
    use crate::command::journal::updates::tests::{add, command as update};
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let send = |server: &Server, name: &str| {
        let at = UnixSeconds::new(NOW + 60);
        let zones = server.manager.zones();
        zones.submit_update(update(name, add(name, 9)), at)
    };
    let refused = send(&server, "b");
    assert!(refused.is_err(), "{refused:?}");
    let ask = server.ask();
    hooks::after_the_hold(|| fail_pointer_sync_for_tests(true));
    let says = server.release("r1", &ask);
    assert!(
        matches!(says, Err(OverrideError::NotSettled(_))),
        "{says:?}"
    );
    let save = replace("zones/example-test/records.zone", "$ORIGIN example.test.\n");
    let save = crate::command::tests::command("save", save);
    let saved = server.manager.submit(save, UnixSeconds::new(NOW + 60));
    assert!(
        matches!(&saved, Err(CommandError::NotSettled { command: own }) if *own == command("r1")),
        "{saved:?}"
    );
    fail_pointer_sync_for_tests(false);
    assert!(server.owes());
    let done = send(&server, "c");
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert!(!server.owes());
    assert_eq!(server.state("r1"), Some(AuditState::Applied));
    let serial = server.serves().unwrap();
    drop(server);
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    assert_eq!(server.serves(), Ok(serial));
    let zones = server.live.snapshot().zones.clone();
    let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
    let has = |label: &str| {
        zone.holds()
            .any(|record| record.name == name(&format!("{label}.{APEX}")))
    };
    assert_eq!((has("b"), has("c")), (false, true));
}

/// A name that this process alone holds, because the start could not write the hold, has no way out
/// before the next start.
/// Break: the preview asks the rows alone, and says that nothing is held.
#[test]
fn a_hold_that_the_start_could_not_write_asks_for_a_start() {
    let (fixture, files) = held();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    server.release("r1", &server.ask()).unwrap();
    let mut held = server.manager.witness_lock();
    let own = held.as_mut().unwrap();
    own.hold_for_this_run([crate::command::witness::apex_key(&name(APEX))]);
    drop(held);
    let shown = server.manager.zones().signing();
    let shown = shown.preview_override("a", &name(APEX)).unwrap_err();
    assert!(
        matches!(&shown, OverrideError::Refused(why) if why.contains("start the server again")),
        "{shown:?}"
    );
}

/// A text that is longer than the ledger takes is cut at a whole character and says so.
/// Break: the cut falls into a character.
#[test]
fn a_long_text_is_cut_at_a_character() {
    assert_eq!(bounded("short"), "short");
    let whole = "x".repeat(MAX_TEXT);
    assert_eq!(bounded(&whole), whole);
    for ahead in 0..4 {
        let long = format!("{}{}", "x".repeat(ahead), "\u{10348}".repeat(MAX_TEXT));
        let cut = bounded(&long);
        assert!(cut.len() <= MAX_TEXT && cut.len() > MAX_TEXT - 12);
        assert!(cut.ends_with(" [cut]"));
    }
}

/// A held name whose serial leaves fewer serials than a zone needs for its first signature is signed all
/// the same, and so are its next versions. Its parent can name the key, so a refusal would leave no way
/// out of the hold.
/// Break: the room is asked of a held name.
#[test]
fn a_held_name_with_few_serials_is_released() {
    let (fixture, files) = held();
    let row = fixture.row();
    let first = dns_proto::Serial::new(row.serial.value().wrapping_sub((1 << 31) - 4));
    let moved = state::WitnessRow { first, ..row };
    fixture.store().write_row_as_is(&moved).unwrap();
    let server = Server::of(&fixture, &files, Clock::Synchronized);
    let before = fixture.serial();
    server.release("r1", &server.ask()).unwrap();
    assert_eq!(server.serves(), Ok(before + 1));
    let later = u64::try_from(NOW + 20 * DAY).unwrap();
    let (_dir, clock) = clock_with(later, Clock::Synchronized);
    let renewed = server.manager.zones().renew_signatures(&id(), &clock);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
    assert_eq!(server.serves(), Ok(before + 2));
}
