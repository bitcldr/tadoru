//! A statement of the freeze state of a zone that this server signs or served signed, with the
//! server stopped. The row of such a zone holds the serial of a signed version, so no serial of the
//! journal is judged against it.

use dns_proto::Serial;

use tadoru_core::CommandState;
use zone_store::journal::FAIL_NEXT_HELD_SYNC;

use super::freeze::{example_journal, seeded_pair};
use super::signed::{open_step, raise};
use super::statement_steps::{make, statements_of};
use super::statements::{decide, in_doubt};
use super::sweeps::clock_with;
use super::*;
use crate::command::signing::guard::hooks::{FAIL_NEXT_LOOK, with_later_build};
use crate::command::signing::guard::tests::{META, hold, serve_signed, signed_meta};
use crate::command::signing::guard::{STOP_HELD, STOP_LOST, STOP_UNSIGNED};
use crate::command::signing::lost::tests::{Keys, lose, start_with};
use crate::command::signing::renew::Renewed;
use crate::command::stopped::statement::{StatementStop, stop_next_statement};
use crate::command::{
    JournalCommandError, NextStart, STOP_FENCED, STOP_FREEZE_UNCERTAIN, Stated, StatementDecision,
};

/// The serial at the head of the journal of [`in_doubt`].
const HEAD: u32 = 2;
/// A serial that no thaw frame from [`HEAD`] passes.
const FAR: u32 = HEAD + (1 << 31) - 1;

/// The statement of a freeze at [`HEAD`].
const FROZEN: Stated = Stated::FrozenAt(Serial::new(HEAD));

/// [`make`], by a process that has the key files `keys`.
fn make_with(
    dir: &tempfile::TempDir,
    keys: &Keys,
    stated: Stated,
) -> Result<crate::command::StatementMade, JournalCommandError> {
    let manager = keys
        .clone()
        .given(ConfigManager::open(&roots_of(dir)).unwrap());
    let at = UnixSeconds::new(NOW + 80);
    let id = super::waits::example();
    let StatementDecision::Statement(statement) =
        manager.stopped().decide_statement(&id, stated, at)?
    else {
        panic!("a statement to make");
    };
    let command = crate::command::tests::id("stated");
    manager.stopped().make_statement(
        statement,
        &command,
        ("uid:1000", &tadoru_core::Acting::server()),
        at,
    )
}

/// How a zone with a doubt is one that this server signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signs {
    Not,
    Policy,
    Served,
    Held,
}

/// [`in_doubt`], with `example.test` as `signs` says and its row at `serial` in the state `state`.
fn doubted(signs: Signs, serial: u32, state: WitnessState) -> tempfile::TempDir {
    let dir = in_doubt();
    match signs {
        Signs::Not => {}
        Signs::Policy => {
            // A zone in doubt takes no change, so its doubt goes for the generation and comes back.
            make(&dir, Stated::NotFrozen, "before").unwrap();
            let (manager, _live, _witness, replayed) = started(&dir, NOW + 60, |_| {});
            replayed.unwrap();
            let payload = crate::command::tests::replace(META, &signed_meta());
            with_later_build(|| generation(&manager, "sign", payload, NOW + 61));
            drop(manager);
            let ledger = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE));
            let gone = ledger.unwrap().execute("DELETE FROM freeze_statements", []);
            assert_eq!(gone.unwrap(), 1);
        }
        Signs::Served => serve_signed(&dir, "example.test"),
        Signs::Held => hold(&dir, "example.test"),
    }
    let mut put = row(&rows_of(&dir), "example.test").unwrap().clone();
    (put.first, put.serial, put.state) = (Serial::new(serial), Serial::new(serial), state);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    store.write_row_as_is(&put).unwrap();
    drop(store);
    dir
}

/// The words of a refusal.
fn refused<T: std::fmt::Debug>(done: Result<T, JournalCommandError>) -> String {
    match done {
        Err(JournalCommandError::Refused(words)) => words,
        other => panic!("a refusal, not {other:?}"),
    }
}

/// The stop of the zone at a start over `dir`.
fn stop_at_start(dir: &tempfile::TempDir) -> Option<String> {
    let (_manager, live, _witness, replayed) = started(dir, NOW + 100, |_| {});
    replayed.unwrap();
    stop_in(&live, "example-test").unwrap()
}

/// `--frozen-at` at the head is taken for a signed zone whose row lies half the serial space past
/// it, and so is a second statement over the freeze that then stands. Its thaw runs beside the
/// server, whatever the row holds, and the report says that it serves. The control: an unsigned
/// zone is refused, as before. Break: the bound from the head for each zone.
#[test]
fn a_statement_of_a_signed_zone_has_no_bound_from_its_head() {
    let _open = settings::open_signing_for_tests();
    for signs in [Signs::Not, Signs::Policy, Signs::Served, Signs::Held] {
        let dir = doubted(signs, FAR, WitnessState::Served);
        let made = make(&dir, Stated::FrozenAt(Serial::new(HEAD)), "frozen");
        if signs == Signs::Not {
            assert!(refused(made).contains("too far past the head 2 to freeze there"));
            continue;
        }
        let made = made.unwrap_or_else(|error| panic!("{signs:?}: {error}"));
        assert_eq!(made.serial, Serial::new(HEAD), "{signs:?}");
        if signs == Signs::Policy {
            assert_eq!(made.next, NextStart::ServesSigned { frozen: true });
        }
        assert_eq!(statements_of(&dir).len(), 1);
    }
}

/// The report of a statement on a signed zone gives the stop that the next start gives, word for
/// word: a fenced row with its raise, a hold, and an unsigned zone at a name that was served
/// signed. With a policy and a row that stops nothing, it says that the signed version serves, and
/// no serial of the source is judged against the row. Break: a report that knows no hold.
#[test]
fn a_statement_reports_the_next_start_of_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    use WitnessState::{Fenced, Served};
    for stated in [Stated::NotFrozen, Stated::FrozenAt(Serial::new(HEAD))] {
        for (signs, state) in [
            (Signs::Policy, Served),
            (Signs::Policy, Fenced),
            (Signs::Served, Served),
            (Signs::Held, Served),
            (Signs::Held, Fenced),
        ] {
            let case = format!("{stated:?}, {signs:?}, {state:?}");
            let dir = doubted(signs, 700, state);
            let made = make(&dir, stated, "stated").unwrap();
            let frozen = stated != Stated::NotFrozen;
            if (signs, state) == (Signs::Policy, Served) {
                assert_eq!(made.next, NextStart::ServesSigned { frozen }, "{case}");
                let line = made.lines()[2].clone();
                assert_eq!(line.contains(", frozen,"), frozen, "{line}");
                continue;
            }
            let NextStart::Stopped(stops) = made.next else {
                panic!("{case}: {:?}", made.next);
            };
            assert_eq!(stops.len(), 1, "{case}");
            if state == Fenced {
                assert!(stops[0].starts_with(STOP_FENCED), "{case}: {stops:?}");
                assert!(stops[0].contains("tadoru zone witness raise"), "{stops:?}");
            }
            assert_eq!(Some(stops[0].clone()), stop_at_start(&dir), "{case}");
        }
    }
}

/// The serial of the source of a signed zone can lie past the bound of its row, ahead of the last
/// serial. The report judges no serial of the source, so it gives no stop. The control: an unsigned
/// zone with that row stops for the bound. Break: a report that judges the serial of the source.
#[test]
fn a_statement_judges_no_serial_of_a_signed_source() {
    let _open = settings::open_signing_for_tests();
    let first = HEAD.wrapping_sub((1 << 31) + 10);
    for signs in [Signs::Policy, Signs::Not] {
        let dir = doubted(signs, first, WitnessState::Served);
        let mut past = row(&rows_of(&dir), "example.test").unwrap().clone();
        past.serial = Serial::new(first.wrapping_add(100));
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        store.write_row_as_is(&past).unwrap();
        drop(store);
        let next = make(&dir, Stated::NotFrozen, "stated").unwrap().next;
        if signs == Signs::Policy {
            assert_eq!(next, NextStart::ServesSigned { frozen: false });
            continue;
        }
        let NextStart::Stopped(stops) = next else {
            panic!("{next:?}");
        };
        assert!(
            stops[0].starts_with(crate::command::STOP_BOUND),
            "{stops:?}"
        );
    }
}

/// A step of the signing that did not end reads the journal again, so no statement comes before its
/// end, and nothing is written. A cut and a remake of a signed zone stay refused. Breaks: a
/// statement that looks at no open step, and one that opens the bar for each journal command.
#[test]
fn a_statement_waits_for_the_signing_and_opens_no_other_command() {
    let _open = settings::open_signing_for_tests();
    let dir = doubted(Signs::Served, 700, WitnessState::Served);
    open_step(&dir, "example.test");
    let journal = || std::fs::read(example_journal(&dir)).unwrap();
    let before = journal();
    for stated in [Stated::NotFrozen, Stated::FrozenAt(Serial::new(HEAD))] {
        let refused = refused(make(&dir, stated, "stated"));
        assert!(
            refused.contains("did not end. Start the server once"),
            "{refused}"
        );
    }
    assert_eq!(journal(), before);
    assert!(statements_of(&dir).is_empty());

    let dir = doubted(Signs::Policy, 700, WitnessState::Served);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let id = super::waits::example();
    let barred = "cannot change a signed zone yet";
    let stopped = manager.stopped();
    assert!(refused(stopped.decide_remake(&id)).contains(barred));
    assert!(refused(manager.stopped().decide_cut(&id, None)).contains(barred));
}

/// Crash a `--frozen-at` of `example-test` over `dir` at `stop`.
fn crash(dir: &tempfile::TempDir, stop: StatementStop) {
    stop_next_statement(stop);
    assert!(make(dir, FROZEN, "first").is_err(), "{stop:?}");
}

/// The state of the one statement of `dir`, and how many frames its journal holds.
fn left(dir: &tempfile::TempDir) -> (CommandState, usize) {
    let statements = statements_of(dir);
    assert_eq!(statements.len(), 1);
    let journal = std::fs::read(example_journal(dir)).unwrap();
    let frames = zone::journal::read(&journal).unwrap().transactions.len();
    (statements[0].state, frames)
}

/// The refusal of a raise of another zone while the statement of `example-test` waits.
fn raise_waits(dir: &tempfile::TempDir) {
    let refused = raise(dir, "lab.test", Serial::new(9), None).unwrap_err();
    let refused = refused.to_string();
    let command = "`tadoru zone journal settle-freeze example-test --frozen-at 2`";
    assert!(refused.contains(command), "{refused}");
    let exported = crate::command::stopped::export::zone_at_head(
        &roots_of(dir),
        &zone::ZoneId::new("lab-test").unwrap(),
        &state::Owner::take(&state_root(dir)).unwrap(),
        crate::command::signing::lost::tests::Keys::default().opener(),
    );
    let exported = exported.map(drop).unwrap_err().to_string();
    assert!(exported.contains(command), "{exported}");
}

/// Sign `example-test` with a key file, and see that it serves, frozen.
fn serves_frozen(manager: ConfigManager, live: &Live) -> ConfigManager {
    let apex = crate::command::signing::guard::tests::name("example.test");
    let (key, _) = crate::command::witness::restore_keys::key_file_for_tests(&apex);
    let id = super::waits::example();
    let manager = Keys::default().loading(&id, key).given(manager);
    let wall = u64::try_from(NOW).unwrap() + 200;
    let (_dir, clock) = clock_with(wall, tadoru_core::Clock::Synchronized);
    let renewed = manager.zones().renew_signatures(&id, &clock);
    assert!(matches!(renewed, Renewed::Moved { .. }), "{renewed:?}");
    let zones = live.snapshot().zones.clone();
    let zone = zones.iter().find(|zone| *zone.id() == id).unwrap();
    assert_eq!(zone.stopped(), None);
    assert!(zone.frozen().is_some());
    manager
}

/// A start ends the statement of a signed zone or of a held one that a crash left: `failed` with no
/// frame, and `activated` with one. It adds no frame, and it changes neither the row of the zone
/// nor the journal. The zone is frozen then, and serves with its signature where it has a policy. A
/// raise of another zone waits for the start, names the zone and its command, and passes after it.
/// Break: a start that leaves each command of a signed zone.
#[test]
fn a_start_ends_a_crashed_statement_of_a_signed_zone() {
    let _open = settings::open_signing_for_tests();
    use StatementStop::{AfterAppend, AfterRecord, SettleFails};
    for signs in [Signs::Policy, Signs::Served, Signs::Held] {
        for stop in [AfterRecord, AfterAppend, SettleFails] {
            let case = format!("{signs:?}, {stop:?}");
            let dir = doubted(signs, 700, WitnessState::Served);
            crash(&dir, stop);
            raise_waits(&dir);
            let journal = std::fs::read(example_journal(&dir)).unwrap();
            let before = row(&rows_of(&dir), "example.test").unwrap().clone();
            let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
            replayed.unwrap();
            let at_start = stop_in(&live, "example-test").unwrap().unwrap();
            let ended = match stop {
                AfterRecord => (CommandState::Failed, 0),
                _ => (CommandState::Activated, 1),
            };
            assert_eq!(left(&dir), ended, "{case}");
            assert_eq!(
                at_start.starts_with(STOP_FREEZE_UNCERTAIN),
                stop == AfterRecord,
                "{case}: {at_start}"
            );
            assert_eq!(std::fs::read(example_journal(&dir)).unwrap(), journal);
            assert_eq!(row(&rows_of(&dir), "example.test"), Some(&before));
            let served = stop != AfterRecord && signs == Signs::Policy;
            let manager = match served {
                true => serves_frozen(manager, &live),
                false => manager,
            };
            drop(manager);
            if stop != AfterRecord {
                let word = [STOP_UNSIGNED, STOP_HELD][usize::from(signs == Signs::Held)];
                assert!(served || at_start.starts_with(word), "{case}: {at_start}");
                let certain = refused(decide(&dir, Stated::NotFrozen));
                assert!(certain.contains("nothing to settle"), "{certain}");
            }
            raise(&dir, "lab.test", Serial::new(9), None).unwrap();
        }
    }
}

/// Where the sync of the journal or the write of the ledger fails at a start, the server starts,
/// the command stays, and the zone keeps its stop. So does the statement of a zone with an open
/// step of its signing. The refusal of a raise of another zone names the zone and its command, and
/// the next start ends the statement. Breaks: a start that syncs nothing, one that looks at no open
/// step, and a refusal that names the start alone.
#[test]
fn a_statement_that_a_start_cannot_settle_waits() {
    let _open = settings::open_signing_for_tests();
    for fault in ["sync", "ledger", "step"] {
        let dir = doubted(Signs::Policy, 700, WitnessState::Served);
        crash(&dir, StatementStop::AfterAppend);
        match fault {
            "sync" => FAIL_NEXT_HELD_SYNC.set(true),
            "ledger" => stop_next_statement(StatementStop::SettleFails),
            _ => open_step(&dir, "example.test"),
        }
        let mut at_start = None;
        let log = crate::command::witness::lists::tests::logged_debug(|| {
            at_start = stop_at_start(&dir);
        });
        let at_start = at_start.unwrap();
        let command = "`tadoru zone journal settle-freeze example-test --frozen-at 2`";
        assert_eq!(log.contains(command), fault != "step", "{fault}: {log}");
        assert!(!FAIL_NEXT_HELD_SYNC.get());
        assert!(
            at_start.starts_with(STOP_FREEZE_UNCERTAIN),
            "{fault}: {at_start}"
        );
        assert_eq!(left(&dir), (CommandState::Received, 1), "{fault}");
        raise_waits(&dir);
        if fault == "step" {
            let ledger = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE));
            let ended = "DELETE FROM signing_targets; DELETE FROM signing_decisions";
            ledger.unwrap().execute_batch(ended).unwrap();
        }
        let at_start = stop_at_start(&dir).unwrap();
        assert!(!at_start.starts_with(STOP_FREEZE_UNCERTAIN), "{at_start}");
        assert_eq!(left(&dir), (CommandState::Activated, 1), "{fault}");
    }
}

/// A start counts only the frame of the statement: at its sequence, in its journal, and with the
/// digest of its command. With another sequence or another journal in the ledger, the command
/// waits, as each command of a signed zone. With another command, no frame is there, so it fails.
/// Breaks: a match without each of the three.
#[test]
fn a_start_counts_no_other_frame_for_a_statement() {
    let _open = settings::open_signing_for_tests();
    for (change, state) in [
        (
            "UPDATE freeze_statements SET sequence = 7",
            CommandState::Received,
        ),
        (
            "UPDATE freeze_statements SET journal = zeroblob(16)",
            CommandState::Received,
        ),
        (
            "PRAGMA foreign_keys = OFF;
             UPDATE commands SET id = 'other' WHERE id = 'first';
             UPDATE command_zones SET command = 'other' WHERE command = 'first';
             UPDATE freeze_statements SET command = 'other'",
            CommandState::Failed,
        ),
    ] {
        let dir = doubted(Signs::Policy, 700, WitnessState::Served);
        crash(&dir, StatementStop::AfterAppend);
        let ledger = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE));
        ledger.unwrap().execute_batch(change).unwrap();
        let at_start = stop_at_start(&dir).unwrap();
        assert!(at_start.starts_with(STOP_FREEZE_UNCERTAIN), "{at_start}");
        assert_eq!(left(&dir), (state, 1), "{change}");
    }
}

/// A run again syncs the journal before it counts the frame of an earlier run, which can stand in
/// the cache alone. Where the sync fails, the command stays at `received`, and a later run ends it.
/// Break: a settle from the read alone.
#[test]
fn a_run_again_syncs_the_journal_before_it_settles() {
    let _open = settings::open_signing_for_tests();
    for signs in [Signs::Not, Signs::Policy] {
        let dir = doubted(signs, 2, WitnessState::Served);
        crash(&dir, StatementStop::AfterAppend);
        FAIL_NEXT_HELD_SYNC.set(true);
        let failed = decide(&dir, FROZEN).unwrap_err().to_string();
        assert!(failed.contains("a sync that fails"), "{failed}");
        assert_eq!(left(&dir), (CommandState::Received, 1), "{signs:?}");
        assert!(matches!(
            decide(&dir, FROZEN),
            Ok(StatementDecision::Finished { .. })
        ));
        assert_eq!(left(&dir), (CommandState::Activated, 1), "{signs:?}");
    }
}

/// Where the rows of the signing do not read, nothing says that no step is open or that the zone is
/// not signed. So a statement, a cut and a remake write nothing then: the new journal of a remake
/// that stopped stays beside the old one, and the ledger stays. The control: with rows that read
/// and no open step, the new journal goes into place. Break: a read that failed taken for a store
/// that protects no name.
#[test]
fn a_journal_command_writes_nothing_where_the_signing_does_not_read() {
    let _open = settings::open_signing_for_tests();
    let dir = seeded_pair();
    let path = example_journal(&dir);
    let mut damaged = std::fs::read(&path).unwrap();
    damaged.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, damaged).unwrap();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let decided = manager.stopped().decide_remake(&super::waits::example());
    let Ok(crate::command::RemakeDecision::Remake(made)) = decided else {
        panic!("{decided:?}");
    };
    let command = state::JournalCommand {
        id: &crate::command::tests::id("remake"),
        origin: &crate::command::tests::by_hand(),
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake example-test",
        now: UnixSeconds::new(NOW + 50),
    };
    crate::command::fail_journal_step_for_tests(3);
    manager.stopped().make_remake(made, &command).unwrap_err();
    drop(manager);
    serve_signed(&dir, "example.test");
    open_step(&dir, "example.test");

    let new = path.with_file_name("updates.jnl.new");
    let ledger = || -> String {
        let ledger = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE)).unwrap();
        let all = "SELECT (SELECT group_concat(id || state) FROM commands)
             || (SELECT group_concat(hex(journal) || in_place) FROM journals)
             || (SELECT count(*) FROM freeze_statements)";
        ledger.query_row(all, [], |row| row.get(0)).unwrap()
    };
    let stands = || {
        let files = [&path, &new].map(|file| std::fs::read(file).unwrap());
        (files, ledger())
    };
    let before = stands();
    FAIL_NEXT_LOOK.set(true);
    let unread = refused(decide(&dir, FROZEN));
    assert!(
        unread.contains("does not say whether a step of the signing of zone example-test"),
        "{unread}"
    );
    assert_eq!(stands(), before);
    assert!(refused(decide(&dir, FROZEN)).contains("did not end"));
    assert_eq!(stands(), before);

    // A cut and a remake would write the journal of a zone that can be signed.
    let id = super::waits::example();
    for is_cut in [true, false] {
        let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
        FAIL_NEXT_LOOK.set(true);
        let unread = match is_cut {
            true => refused(manager.stopped().decide_cut(&id, None)),
            false => refused(manager.stopped().decide_remake(&id)),
        };
        assert!(
            unread.contains("does not say whether zone example-test at example.test. is signed"),
            "{unread}"
        );
        assert!(unread.ends_with("Start the server once, stop it, and run this again"));
        let apex = crate::command::signing::guard::tests::name("example.test");
        FAIL_NEXT_LOOK.set(true);
        let reason = manager.bar_at(&id, &apex, false).unwrap();
        assert!(
            reason.ends_with("(a look that fails, for a test)"),
            "{reason}"
        );
        assert_eq!(stands(), before, "a cut: {is_cut}");
    }

    let sql = rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE)).unwrap();
    sql.execute_batch("DELETE FROM signing_targets; DELETE FROM signing_decisions")
        .unwrap();
    drop(sql);
    decide(&dir, FROZEN).unwrap();
    assert!(!new.exists());
}

/// After a loss of the facts of the signing, the next start holds a zone with a policy and each
/// zone that a key file names, and it stops each primary where a key file does not say its zone.
/// The report of a statement gives that stop, word for word, also for two such files. Breaks: a
/// report from the rows alone, and one that lists each file.
#[test]
fn a_statement_reports_the_hold_of_lost_facts() {
    let _open = settings::open_signing_for_tests();
    let named = || Keys::default().of("example-test", "example.test");
    let damaged = || Keys::default().damaged("other-test");
    for (signs, keys, word) in [
        (Signs::Policy, Keys::default(), STOP_HELD),
        (Signs::Policy, damaged(), STOP_HELD),
        (Signs::Not, named(), STOP_HELD),
        (Signs::Not, damaged(), STOP_LOST),
        (Signs::Not, damaged().damaged("third-test"), STOP_LOST),
    ] {
        for stated in [Stated::NotFrozen, FROZEN] {
            let case = format!("{signs:?}, {word}, {stated:?}");
            let dir = doubted(signs, HEAD, WitnessState::Served);
            lose(&dir);
            let made = make_with(&dir, &keys, stated).unwrap();
            let NextStart::Stopped(stops) = made.next else {
                panic!("{case}: {:?}", made.next);
            };
            assert!(stops[0].starts_with(word), "{case}: {stops:?}");
            let (_manager, live) = start_with(&dir, NOW + 100, keys.clone());
            let at_start = stop_in(&live, "example-test").unwrap();
            assert_eq!(at_start, Some(stops.join(" ")), "{case}");
        }
    }
}

/// After a loss of the facts, the row of a zone that only a key file names can hold the serial of a
/// signed version, so the zone has no bound from its head. The controls: a zone that no key file
/// names is refused, and so is one beside a key file that does not say its zone, with that file
/// named. Break: a bound from the rows alone.
#[test]
fn a_key_file_lifts_the_bound_after_lost_facts() {
    let _open = settings::open_signing_for_tests();
    for (keys, words) in [
        (Keys::default().of("example-test", "example.test"), None),
        (
            Keys::default().of("other-test", "other.test"),
            Some("restore a backup"),
        ),
        (
            Keys::default().damaged("other-test"),
            Some("secrets/dnssec/other-test/keys.toml"),
        ),
    ] {
        let dir = doubted(Signs::Not, FAR, WitnessState::Served);
        lose(&dir);
        let made = make_with(&dir, &keys, FROZEN);
        let Some(words) = words else {
            made.unwrap();
            continue;
        };
        let refused = refused(made);
        assert!(refused.contains("too far past the head 2"), "{refused}");
        assert!(refused.contains(words), "{refused}");
        assert!(statements_of(&dir).is_empty());
    }
}
