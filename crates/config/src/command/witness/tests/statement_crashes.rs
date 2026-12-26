//! The crashes of a statement of a freeze state:
//! each row of the table of crashes, through a stop of the steps, ends as that row says, at the
//! next start and at a run again.
#![cfg(debug_assertions)]

use super::freeze::example_journal;
use super::statement_steps::{make, statements_of};
use super::statements::{decide, in_doubt};
use super::*;
use crate::command::stopped::statement::{StatementStop, stop_next_statement};
use crate::command::{JournalCommandError, Stated, StatementDecision};
use dns_proto::Serial;
use tadoru_core::CommandState;
use tadoru_core::UnixSeconds;

/// Who meets what a crash left first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// The next start.
    Start,
    /// A run again of the command, with the server stopped.
    Run,
}

/// The state of the command of the only statement of `example-test` in `dir`.
fn settle_of(dir: &tempfile::TempDir) -> CommandState {
    let held = statements_of(dir);
    assert_eq!(held.len(), 1, "{held:?}");
    held[0].state
}

/// Whether the next start over `dir` stops `example-test` with `freeze-uncertain`.
fn uncertain_at_start(dir: &tempfile::TempDir, now: i64) -> bool {
    let (_manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    stop_in(&live, "example-test")
        .flatten()
        .is_some_and(|stop| stop.starts_with(crate::command::STOP_FREEZE_UNCERTAIN))
}

/// A crash after the command is recorded and before the append: the next start settles it
/// `failed`, and the zone stays `freeze-uncertain`. A run again settles it `failed` first, and
/// then states afresh, which holds. The control: the run with no stop holds at once.
#[test]
fn a_crash_before_the_append_settles_the_statement_failed() {
    for next in [Next::Start, Next::Run] {
        let dir = in_doubt();
        stop_next_statement(StatementStop::AfterRecord);
        assert!(make(&dir, Stated::FrozenAt(Serial::new(2)), "first").is_err());
        assert_eq!(settle_of(&dir), CommandState::Received);
        match next {
            Next::Start => {
                assert!(uncertain_at_start(&dir, NOW + 100));
                assert_eq!(settle_of(&dir), CommandState::Failed);
            }
            Next::Run => {
                make(&dir, Stated::FrozenAt(Serial::new(2)), "second").unwrap();
                let held = statements_of(&dir);
                let states: Vec<_> = held
                    .iter()
                    .map(|held| (held.command.as_str(), held.state))
                    .collect();
                assert_eq!(
                    states,
                    [
                        ("first", CommandState::Failed),
                        ("second", CommandState::Activated)
                    ]
                );
                assert!(!uncertain_at_start(&dir, NOW + 100));
            }
        }
    }
}

/// A crash during the append, which leaves a frame cut short: the reading of the start cuts the
/// torn frame, and the statement settles `failed`. The control: the whole frame of the next test.
#[test]
fn a_torn_freeze_frame_settles_the_statement_failed() {
    let dir = in_doubt();
    stop_next_statement(StatementStop::AfterAppend);
    assert!(make(&dir, Stated::FrozenAt(Serial::new(2)), "torn").is_err());
    let path = example_journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 3]).unwrap();
    assert!(uncertain_at_start(&dir, NOW + 100));
    assert_eq!(settle_of(&dir), CommandState::Failed);
}

/// A crash after the append and before the settle: the next start settles the statement
/// `activated` from its frame, and serves the zone frozen, so an update is refused. A run again settles it instead and
/// answers that an earlier run stated it. Break: a settle of an earlier run that reads no frame.
#[test]
fn a_crash_after_the_append_settles_the_statement_activated() {
    for next in [Next::Start, Next::Run] {
        let dir = in_doubt();
        stop_next_statement(StatementStop::AfterAppend);
        assert!(make(&dir, Stated::FrozenAt(Serial::new(2)), "first").is_err());
        assert_eq!(settle_of(&dir), CommandState::Received);
        match next {
            Next::Start => {
                let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
                replayed.unwrap();
                assert_eq!(stop_in(&live, "example-test"), Some(None));
                assert_eq!(settle_of(&dir), CommandState::Activated);
                let answered = manager
                    .zones()
                    .submit_update(command("u7", add("d", 4)), UnixSeconds::new(NOW + 110));
                assert!(
                    matches!(answered, Err(crate::command::UpdateFailed::Frozen { .. })),
                    "{answered:?}"
                );
            }
            Next::Run => {
                let decided = decide(&dir, Stated::FrozenAt(Serial::new(2))).unwrap();
                assert_eq!(
                    decided,
                    StatementDecision::Finished {
                        command: crate::command::tests::id("first"),
                        stated: Stated::FrozenAt(Serial::new(2)),
                    }
                );
                assert_eq!(settle_of(&dir), CommandState::Activated);
                assert!(!uncertain_at_start(&dir, NOW + 100));
            }
        }
    }
}

/// A settle that fails after the append: the run fails and says that the next start or a run
/// again settles it, the highest sequence of the journal holds the place of the frame, and the
/// next start settles the statement `activated`. The control: the run with no fault settles it.
#[test]
fn a_settle_that_fails_after_the_append_is_settled_by_the_next_start() {
    let dir = in_doubt();
    stop_next_statement(StatementStop::SettleFails);
    let made = make(&dir, Stated::FrozenAt(Serial::new(2)), "first");
    let Err(JournalCommandError::Unfinished(text)) = made else {
        panic!("{made:?}");
    };
    assert!(
        text.starts_with("the freeze frame is in the journal, and the ledger did not settle"),
        "{text}"
    );
    let held = statements_of(&dir);
    assert_eq!(held[0].state, CommandState::Received);
    let journal = held[0].journal.unwrap();
    assert_eq!(
        ControlStore::open(&state_root(&dir))
            .unwrap()
            .highest_sequence(journal)
            .unwrap(),
        Some(held[0].sequence)
    );
    assert!(!uncertain_at_start(&dir, NOW + 100));
    assert_eq!(settle_of(&dir), CommandState::Activated);
}

/// A statement that writes no frame over a gone journal, faulted before its transaction, leaves no
/// row, and the zone stays gone and `freeze-uncertain`, not lost. The control: a command at
/// `received` that names the zone, as a statement recorded before its activation would leave it,
/// makes the gone journal read as lost, which is why `--not-frozen` writes no such row.
#[test]
fn a_statement_with_no_frame_leaves_no_row_that_makes_a_gone_journal_lost() {
    for received in [false, true] {
        let dir = super::freeze::seeded_pair();
        std::fs::remove_file(example_journal(&dir)).unwrap();
        match received {
            false => {
                stop_next_statement(StatementStop::BeforeActivate);
                assert!(make(&dir, Stated::NotFrozen, "gone").is_err());
                assert!(statements_of(&dir).is_empty());
            }
            true => {
                ControlStore::open(&state_root(&dir))
                    .unwrap()
                    .record_without_revision(
                        &crate::command::tests::id("left"),
                        &tadoru_core::ChangeOrigin::Api {
                            user: String::from("uid:1000"),
                        },
                        &tadoru_core::Acting::server(),
                        "zone journal settle-freeze example-test not-frozen",
                        &["example-test"],
                        UnixSeconds::new(NOW + 80),
                    )
                    .unwrap();
            }
        }
        let (_manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let stop = stop_in(&live, "example-test").unwrap().unwrap();
        let gone = format!(
            "{}: the journal of zone example-test is gone",
            crate::command::STOP_FREEZE_UNCERTAIN
        );
        assert_eq!(stop.starts_with(&gone), !received, "{stop}");
    }
}
