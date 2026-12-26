//! A statement of the freeze state of a zone that this server signs or served signed, with the
//! server stopped. The row of such a zone holds the serial of a signed version, so no serial of the
//! journal is judged against it.

use dns_proto::Serial;

use super::signed::open_step;
use super::statement_steps::{make, statements_of};
use super::statements::in_doubt;
use super::*;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::guard::tests::{META, hold, serve_signed, signed_meta};
use crate::command::stopped::statement::{StatementStop, stop_next_statement};
use crate::command::{JournalCommandError, NextStart, STOP_FENCED, Stated, StatementDecision};

/// The serial at the head of the journal of [`in_doubt`].
const HEAD: u32 = 2;
/// A serial that no thaw frame from [`HEAD`] passes.
const FAR: u32 = HEAD + (1 << 31) - 1;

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
/// server, whatever the row holds. The control: an unsigned zone is refused, as before. Break: the
/// bound from the head for each zone.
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
        assert_eq!(statements_of(&dir).len(), 1);
    }
}

/// The report of a statement on a signed zone gives the stop that the next start gives, word for
/// word: a fenced row with its raise, a hold, and an unsigned zone at a name that was served signed.
/// With a policy and a row that stops nothing, it says that the signed version serves, and no
/// serial of the source is judged against the row. Breaks: a report that judges the serial of the
/// source, and one that knows no hold.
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

/// A step of the signing that did not end reads the journal again, so no statement comes before its
/// end, and nothing is written. A cut and a remake of a signed zone stay refused. Breaks: a
/// statement that looks at no open step, and one that opens the bar for each journal command.
#[test]
fn a_statement_waits_for_the_signing_and_opens_no_other_command() {
    let _open = settings::open_signing_for_tests();
    let dir = doubted(Signs::Served, 700, WitnessState::Served);
    open_step(&dir, "example.test");
    let journal = || std::fs::read(super::freeze::example_journal(&dir)).unwrap();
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

/// A crash of a statement on a signed zone leaves a zone that the same command settles, before and
/// after its frame is in the journal. The start between them writes nothing for the zone, and it
/// stays in doubt.
#[test]
fn a_crashed_statement_of_a_signed_zone_ends_with_a_run_again() {
    let _open = settings::open_signing_for_tests();
    let frozen = Stated::FrozenAt(Serial::new(HEAD));
    for (stop, is_there) in [
        (StatementStop::AfterRecord, false),
        (StatementStop::AfterAppend, true),
    ] {
        let dir = doubted(Signs::Policy, 700, WitnessState::Served);
        stop_next_statement(stop);
        assert!(make(&dir, frozen, "first").is_err());
        let at_start = stop_at_start(&dir).unwrap();
        assert!(
            at_start.starts_with(crate::command::STOP_FREEZE_UNCERTAIN),
            "{stop:?}: {at_start}"
        );
        match is_there {
            true => assert!(matches!(
                super::statements::decide(&dir, frozen),
                Ok(StatementDecision::Finished { .. })
            )),
            false => drop(make(&dir, frozen, "second").unwrap()),
        }
        let at_start = stop_at_start(&dir);
        assert!(
            at_start
                .as_ref()
                .is_none_or(|stop| !stop.starts_with(crate::command::STOP_FREEZE_UNCERTAIN)),
            "{stop:?}: {at_start:?}"
        );
    }
}
