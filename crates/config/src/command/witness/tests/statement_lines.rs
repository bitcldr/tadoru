//! The lines of `tadoru zone journal settle-freeze`, its message for the flags, and the line of a
//! cut or a remake that records `unread`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::freeze::{ahead_by_five, example_journal, seeded_pair};
use super::statement_steps::make;
use super::statements::in_doubt;
use super::*;
use crate::command::{Stated, StatedFlagsError, stated_from_flags, statement_finished_line};
use dns_proto::Serial;

/// The message of neither flag and of both.
const FLAGS: &str = "state one of --not-frozen or --frozen-at <serial>";

/// Each flag alone gives its statement, and neither or both give their cause, which reads as the
/// message of the table. Breaks: take `--not-frozen` beside `--frozen-at`, or swap the two causes.
#[test]
fn the_flags_give_one_statement_or_the_message() {
    assert_eq!(stated_from_flags(true, None), Ok(Stated::NotFrozen));
    assert_eq!(
        stated_from_flags(false, Some(Serial::new(7))),
        Ok(Stated::FrozenAt(Serial::new(7)))
    );
    let neither = stated_from_flags(false, None).unwrap_err();
    assert_eq!(neither, StatedFlagsError::Neither);
    assert_eq!(neither.to_string(), FLAGS);
    let both = stated_from_flags(true, Some(Serial::new(7))).unwrap_err();
    assert_eq!(both, StatedFlagsError::Both);
    assert_eq!(both.to_string(), FLAGS);
}

/// A statement prints what it stated with its command, the journal that it binds with the serial
/// at its head, and what the next start does: serve, serve frozen, serve past the row, or stay
/// stopped with the reason that the start gives. `--not-frozen` names an edit that waits in the
/// configuration root, and the control with no edit says nothing of it. Breaks: print the line of
/// an edit on every statement, or drop the reason of a stop.
#[test]
fn a_statement_prints_what_it_stated_and_what_the_next_start_does() {
    let dir = in_doubt();
    let lines = make(&dir, Stated::NotFrozen, "settle").unwrap().lines();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(
        lines[0],
        "stated that zone example-test is not frozen as command settle"
    );
    assert!(
        lines[1].starts_with("the statement binds journal ")
            && lines[1].ends_with(" at update 0, with serial 2 at its head"),
        "{lines:?}"
    );
    assert_eq!(lines[2], "zone example-test serves again at the next start");

    let dir = in_doubt();
    let lines = make(&dir, Stated::FrozenAt(Serial::new(2)), "frozen")
        .unwrap()
        .lines();
    assert_eq!(
        lines[0],
        "stated that zone example-test is frozen at serial 2 as command frozen"
    );
    assert_eq!(
        lines[2],
        "zone example-test serves again at the next start, frozen"
    );

    let dir = in_doubt();
    ahead_by_five(&dir);
    let lines = make(&dir, Stated::NotFrozen, "ahead").unwrap().lines();
    assert_eq!(
        lines[2],
        "zone example-test serves again at the next start, after its serial moves past serial 7 \
         that it served"
    );

    let dir = in_doubt();
    rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE))
        .unwrap()
        .execute_batch("UPDATE witness SET state = 'fenced'")
        .unwrap();
    let lines = make(&dir, Stated::NotFrozen, "fenced").unwrap().lines();
    assert!(
        lines[2].starts_with("zone example-test stays stopped at the next start: witness-fenced: ")
            && lines[2].contains("tadoru zone witness accept"),
        "{lines:?}"
    );

    let dir = in_doubt();
    let path = dir.path().join("config/zones/example-test/records.zone");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{text}edited IN A 192.0.2.9\n")).unwrap();
    let lines = make(&dir, Stated::NotFrozen, "edited").unwrap().lines();
    assert_eq!(
        lines.last().unwrap(),
        "an edit of the files of zone example-test waits in the configuration root, and the next \
         start takes it in as an edit of a zone that is not frozen"
    );
}

/// The line of a run that settled the statement of an earlier run names what it stated and its
/// command.
#[test]
fn a_run_that_finished_an_earlier_statement_says_so() {
    let id = zone::ZoneId::new("example-test").unwrap();
    assert_eq!(
        statement_finished_line(
            &id,
            &crate::command::tests::id("earlier"),
            Stated::FrozenAt(Serial::new(9))
        ),
        "an earlier run stated that zone example-test is frozen at serial 9 as command earlier, \
         and this run settled it, so the freeze state of the zone is certain now. Start the server"
    );
}

/// A cut and a remake of a damaged journal record `unread`, and each names the statement to make
/// before the next start. The control: the remake of a whole journal of a listed zone records
/// `read`, and prints no such line. Break: a line on every remake.
#[test]
fn a_cut_or_a_remake_that_records_unread_names_settle_freeze() {
    let line = |made: &str| {
        format!(
            "the freeze state of zone example-test is not certain after this {made}, so the next \
             start stops the zone with freeze-uncertain. Before that start, state it with `tadoru \
             zone journal settle-freeze example-test --not-frozen`, or with `tadoru zone journal \
             settle-freeze example-test --frozen-at <serial>` and the serial at the head of its \
             journal where the zone was frozen"
        )
    };
    let damaged = || {
        let dir = seeded_pair();
        let path = example_journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(&path, &bytes).unwrap();
        dir
    };
    let dir = damaged();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let crate::command::CutDecision::Cut(cut) = manager
        .stopped()
        .decide_cut(&super::waits::example(), None)
        .unwrap()
    else {
        panic!("a cut");
    };
    assert_eq!(cut.freeze_read(), state::FreezeRead::Unread);
    assert_eq!(cut.freeze_line(), Some(line("cut")));
    let dir = damaged();
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let crate::command::RemakeDecision::Remake(remake) = manager
        .stopped()
        .decide_remake(&super::waits::example())
        .unwrap()
    else {
        panic!("a remake");
    };
    assert_eq!(remake.freeze_line(), Some(line("remake")));

    // A listed zone, as a hand edit of the dynamic zone leaves it with no anchor.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(
        &manager,
        "records",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        },
        210,
    );
    drop(manager);
    let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
    let crate::command::RemakeDecision::Remake(remake) = manager
        .stopped()
        .decide_remake(&super::waits::example())
        .unwrap()
    else {
        panic!("a listed zone takes a remake");
    };
    assert_eq!(remake.freeze_read, state::FreezeRead::Read);
    assert_eq!(remake.freeze_line(), None);
}
