//! A statement of a freeze state beside a change of records and a prune: a change of records that
//! the next start decides refuses a statement, a cut below its place that records `read` carries a
//! statement, and a prune of a stated journal keeps it.

use super::freeze::{cut_after_damage, example_journal, seeded_pair};
use super::statement_steps::{make, statements_of};
use super::statements::{decide, in_doubt};
use super::*;
use crate::command::journal::record_submit::tests::submission;
use crate::command::journal::record_submit::{CRASH_AFTER, LandStep, RecordChangeOutcome};
use crate::command::witness::MoveOutcome;
use crate::command::{
    CutDecision, JournalCommandError, STOP_FREEZE_UNCERTAIN, Stated, StatementDecision,
};
use tadoru_core::{CommandId, UnixSeconds};

/// A change of records of `example-test` under `key` at `now` whose landing crashed right after
/// its whole frame: the row is pending, and its command at `received`.
fn records_crashed(manager: &ConfigManager, key: &str, now: i64) -> (state::RecordKey, CommandId) {
    let sent = submission("example-test", key, None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    let at = || UnixSeconds::new(now);
    if let RecordChangeOutcome::Abandoned =
        manager
            .zones()
            .submit_record_change(&sent, &at, &|| true, &at)
    {
        panic!("abandoned");
    }
    let row = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap();
    assert!(
        matches!(row.result(), state::RecordResult::Pending { .. }),
        "{:?}",
        row.result()
    );
    (sent.key(), row.command().clone())
}

/// Settle the row of `key` and `command` `failed` by hand, though its frame stands in the journal.
fn failed_by_hand(manager: &ConfigManager, key: &state::RecordKey, command: &CommandId) {
    let failed = state::RecordSettlement::Failed {
        status: state::ProblemStatus::new(500).unwrap(),
        problem: String::from("a test"),
        body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
    };
    let settled = manager
        .control
        .settle_record_change(key, command, UnixSeconds::new(NOW + 30), |_| failed)
        .unwrap();
    assert!(
        matches!(settled, state::SettledRecordChange::Now(_)),
        "{settled:?}"
    );
}

/// The id of the journal that the file of `example-test` holds.
fn file_journal(dir: &tempfile::TempDir) -> [u8; 16] {
    zone::journal::Header::read(&std::fs::read(example_journal(dir)).unwrap())
        .unwrap()
        .0
        .id
        .octets()
}

/// Give the place `sequence` of the journal of `example-test` to another command, which is
/// `activated`, with the server stopped and a connection of its own.
fn given_to_another(dir: &tempfile::TempDir, sequence: i64) {
    let connection = rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE)).unwrap();
    connection
        .execute(
            "INSERT INTO commands (id, origin, summary, state, received_at)
             VALUES ('other', 'dynamic-update', 'an update', 'activated', 1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO journal_places VALUES ('other', ?1, ?2)",
            rusqlite::params![file_journal(dir).as_slice(), sequence],
        )
        .unwrap();
}

/// The decision of a cut of the journal of `example-test` at `at`, with the server stopped.
fn cut_at(dir: &tempfile::TempDir, at: u64) -> crate::command::Cut {
    match ConfigManager::open(&roots_of(dir))
        .unwrap()
        .stopped()
        .decide_cut(&super::waits::example(), Some(at))
        .unwrap()
    {
        CutDecision::Cut(cut) => cut,
        other => panic!("a cut, not {other:?}"),
    }
}

/// Make `cut` with the server stopped, as `tadoru zone journal cut` does. Gives the new journal.
fn make_cut(dir: &tempfile::TempDir, cut: crate::command::Cut) -> [u8; 16] {
    let id = crate::command::tests::id("cut-records");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut example-test",
        now: UnixSeconds::new(NOW + 150),
    };
    ConfigManager::open(&roots_of(dir))
        .unwrap()
        .stopped()
        .make_cut(cut, &command)
        .unwrap()
}

/// The change of records that stops `example-test` at the next start, beside its doubt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// None: the control.
    Nothing,
    /// A `failed` row whose frame the journal holds.
    SettledWithItsFrame,
    /// A pending row whose place the ledger gives to another command.
    AnotherHolder,
}

/// `example-test` in doubt after a cut of a damaged tail at its last good frame, which keeps the
/// frame of `change`. Gives the command of the change.
fn in_doubt_with(change: Change) -> (tempfile::TempDir, Option<CommandId>) {
    let dir = seeded_pair();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    let command = match change {
        Change::Nothing => None,
        Change::SettledWithItsFrame | Change::AnotherHolder => {
            let (key, command) = records_crashed(&manager, "k1", NOW + 20);
            if change == Change::SettledWithItsFrame {
                failed_by_hand(&manager, &key, &command);
            }
            Some(command)
        }
    };
    drop((manager, live));
    if change == Change::AnotherHolder {
        given_to_another(&dir, 2);
    }
    cut_after_damage(&dir);
    (dir, command)
}

/// A change of records that the next start decides refuses a statement of a zone in doubt, with
/// either flag, and the refusal names the command of the change: a `failed` row whose frame the
/// journal holds, and a pending row whose place another command holds. The whole command, its
/// decision and its make, refuses, and the ledger then holds no statement of the zone. The
/// control: the same zone in doubt with no change of records takes a statement. Breaks: no
/// refusal for a change of records, under which the zone with the `failed` change takes a
/// statement, and the pending change is refused only as a command at `received`; and a statement
/// written under the refusal.
#[test]
fn a_change_of_records_that_the_start_decides_refuses_a_statement() {
    for change in [
        Change::Nothing,
        Change::SettledWithItsFrame,
        Change::AnotherHolder,
    ] {
        let (dir, command) = in_doubt_with(change);
        // The frame of the change, which the cut keeps, raises the head from 2 to 3.
        let head = if command.is_some() { 3 } else { 2 };
        for stated in [Stated::NotFrozen, Stated::FrozenAt(Serial::new(head))] {
            let Some(command) = &command else {
                let decided = decide(&dir, stated);
                assert!(
                    matches!(decided, Ok(StatementDecision::Statement(_))),
                    "{stated:?} {decided:?}"
                );
                continue;
            };
            let text = match make(&dir, stated, "refused") {
                Err(JournalCommandError::Refused(text)) => text,
                other => panic!("a refusal, not {other:?}"),
            };
            let stop = match change {
                Change::SettledWithItsFrame => "the ledger holds it failed at sequence 2",
                _ => "its frame is at its place 2, and the ledger gives that place to other",
            };
            assert!(
                text.starts_with("a change of records of zone example-test waits: ")
                    && text.contains(command.as_str())
                    && text.contains(stop)
                    && text.ends_with(
                        ", which the next start decides. Start the server once, stop it, and run \
                         this again"
                    ),
                "{change:?} {stated:?}: {text}"
            );
            assert_eq!(statements_of(&dir), Vec::new(), "{change:?} {stated:?}");
        }
    }
}

/// `example-test` stated not frozen serves, takes an update, and then a change of records whose
/// row is `failed` though its frame stands, so the next start stops the zone for that change and
/// not for its freeze state. A cut below the place of the change reads the journal whole, which
/// the statement made certain, and drops no freeze and no thaw, so it records `read` and carries
/// the statement: the next start waits only for its serial to move past the one that the dropped
/// change served, then serves the zone and takes an update. The control: the start before the cut
/// stops the zone. Break: a cut that counts only a first journal as certain, which records
/// `unread`.
#[test]
fn a_cut_below_a_change_of_records_that_reads_carries_a_statement() {
    let dir = in_doubt();
    let stated = make(&dir, Stated::NotFrozen, "stated").unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(NOW + 110))
        .unwrap();
    let (key, records) = records_crashed(&manager, "k1", NOW + 120);
    failed_by_hand(&manager, &key, &records);
    let place = manager
        .control
        .places_of(&crate::command::tests::id("u2"))
        .unwrap()[0]
        .sequence;
    drop((manager, live));
    let (manager, live, _witness, replayed) = started(&dir, NOW + 130, |_| {});
    replayed.unwrap();
    let stop = stop_in(&live, "example-test").unwrap().unwrap();
    assert!(
        stop.contains(records.as_str())
            && stop.contains("the ledger holds it failed at sequence 2")
            && !stop.starts_with(STOP_FREEZE_UNCERTAIN),
        "{stop}"
    );
    drop((manager, live));
    assert_eq!(Some(file_journal(&dir)), stated.journal);
    let cut = cut_at(&dir, place);
    assert_eq!(cut.freeze_read(), state::FreezeRead::Read);
    assert_eq!(cut.freeze_line(), None);
    let journal = make_cut(&dir, cut);
    let row = ControlStore::open(&state_root(&dir))
        .unwrap()
        .journal(journal)
        .unwrap()
        .unwrap();
    assert_eq!(row.freeze_read, Some(state::FreezeRead::Read));
    // The cut dropped the serial that the change served, so the zone waits for its serial to
    // move past it, and not for a statement.
    let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
    replayed.unwrap();
    let wait = stop_in(&live, "example-test").unwrap().unwrap();
    assert!(
        wait.contains("its serial moves past the serial 4") && !wait.contains(records.as_str()),
        "{wait}"
    );
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 205));
    assert!(
        matches!(moved.as_slice(), [(_, MoveOutcome::Moved { .. })]),
        "{moved:?} {:?}",
        stop_in(&live, "example-test")
    );
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(NOW + 210))
        .unwrap();
}

/// A checkpoint of `example.test` by hand, so its files hold every transaction of its journal.
fn checkpointed(manager: &ConfigManager, now: i64) {
    manager
        .zones()
        .checkpoint(
            &super::waits::example(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// One prune of a journal that is due, with the server serving. Gives its outcome.
fn prune_now(manager: &ConfigManager) -> Option<crate::command::Pruned> {
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    ran.map(|(zone, outcome)| {
        assert_eq!(zone, super::waits::example());
        outcome.unwrap()
    })
}

/// A prune of a journal stated not frozen raises its base in place, past the place of the
/// statement, and keeps its id, so the statement still binds it: the next start serves the zone
/// and takes an update. The control: the same disk with no prune serves too. Break: a statement
/// that binds a journal only while the base that the ledger holds of it is not past its place,
/// under which the start after the prune stops the zone `freeze-uncertain`.
#[test]
fn a_prune_of_a_stated_journal_keeps_the_statement() {
    for prune in [false, true] {
        let dir = in_doubt();
        let stated = make(&dir, Stated::NotFrozen, "stated").unwrap();
        let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        for (name, label, value) in [
            ("u2", "b", 2),
            ("u3", "c", 3),
            ("u4", "d", 4),
            ("u5", "e", 5),
            ("u6", "f", 6),
        ] {
            manager
                .zones()
                .submit_update(
                    command(name, add(label, value)),
                    UnixSeconds::new(NOW + 110),
                )
                .unwrap();
        }
        checkpointed(&manager, NOW + 120);
        let note = crate::command::journal::updates::tests::note();
        generation(&manager, "note-0", note, NOW + 130);
        for turn in 1..11 {
            generation(
                &manager,
                &format!("note-{turn}"),
                crate::command::tests::replace("notes/a.md", &format!("{turn}\n")),
                NOW + 130 + turn,
            );
        }
        manager
            .zones()
            .submit_update(command("u7", add("g", 7)), UnixSeconds::new(NOW + 150))
            .unwrap();
        state::prune_lock::PruneLock::make(&state_root(&dir)).unwrap();
        if prune {
            let pruned = prune_now(&manager);
            let Some(crate::command::Pruned::Done { base, .. }) = pruned else {
                panic!("a prune, not {pruned:?}");
            };
            assert!(base > stated.sequence, "{base} {}", stated.sequence);
            let bytes = std::fs::read(example_journal(&dir)).unwrap();
            let header = zone::journal::Header::read(&bytes).unwrap().0;
            assert_eq!(
                (Some(header.id.octets()), header.base),
                (stated.journal, base)
            );
        }
        drop((manager, live));
        let (manager, live, _witness, replayed) = started(&dir, NOW + 200, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "example-test"), Some(None), "prune {prune}");
        manager
            .zones()
            .submit_update(command("u8", add("h", 8)), UnixSeconds::new(NOW + 210))
            .unwrap();
    }
}
