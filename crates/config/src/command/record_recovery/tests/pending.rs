//! The decision of each pending change of records at a start (tasks 8a5a and 8a5b), on the disk
//! of a crash of its landing, with what an operator did with the server stopped.

use tadoru_core::{CommandId, CommandState};

use super::super::decide::{DROPPED, NO_FRAME, OTHER_FRAME};
use super::{answer, file_journal, id, two_zones};
use crate::command::ConfigManager;
use crate::command::record_submit::tests::submission;
use crate::command::record_submit::{CRASH_AFTER, LandStep, RecordChangeAnswer};
use crate::command::updates::tests::{journal, restarted_recovered};

/// A change of records of example-test under `key` whose landing crashed right after `step`, with
/// the key and the command of its pending row.
pub(super) fn crashed(
    manager: &ConfigManager,
    key: &str,
    step: LandStep,
) -> (state::RecordKey, CommandId) {
    let sent = submission("example-test", key, None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(step)));
    answer(manager, &sent, 200);
    let row = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap();
    assert!(matches!(row.result(), state::RecordResult::Pending { .. }));
    (sent.key(), row.command().clone())
}

/// The journal command of a run of the command line, as an operator runs it.
fn by_operator<'a>(
    command: &'a CommandId,
    origin: &'a tadoru_core::ChangeOrigin,
    summary: &'a str,
) -> state::JournalCommand<'a> {
    state::JournalCommand {
        id: command,
        origin,
        summary,
        now: 180,
    }
}

/// Append a damaged frame after the last frame of the journal of example-test, so the start would
/// stop the zone, and a cut or a remake takes it.
fn damage_the_end(dir: &tempfile::TempDir) {
    let path = journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = zone::journal::read(&bytes)
        .unwrap()
        .transactions
        .last()
        .map_or(0, |(transaction, _)| transaction.sequence);
    let mut frame = Vec::new();
    zone::journal::Transaction::freeze(last + 1, 2, 190, [7; 16])
        .write(&mut frame)
        .unwrap();
    let end = frame.len() - 1;
    frame[end] ^= 0xff;
    bytes.extend_from_slice(&frame);
    std::fs::write(&path, bytes).unwrap();
}

/// `tadoru zone journal cut example-test --at <at>`, with the server stopped, after damage at the
/// end of the journal, which the cut is for.
pub(super) fn cut_at(dir: &tempfile::TempDir, at: u64) {
    damage_the_end(dir);
    journal_cut(dir, at).unwrap();
}

/// `tadoru zone journal cut example-test --at <at>`, with the server stopped, on the disk as it
/// is, or why the cut refuses it.
pub(super) fn journal_cut(
    dir: &tempfile::TempDir,
    at: u64,
) -> Result<(), crate::command::JournalCommandError> {
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
    let crate::command::cut::CutDecision::Cut(cut) = manager.decide_cut(&id(), Some(at))? else {
        panic!("a cut at {at}");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = CommandId::new(format!("cut-at-{at}")).unwrap();
    manager
        .make_cut(
            cut,
            &by_operator(&command, &origin, "zone journal cut example-test"),
        )
        .map(|_| ())
}

/// `tadoru zone journal remake example-test`, with the server stopped, after damage at the end of
/// the journal.
pub(super) fn remade(dir: &tempfile::TempDir) {
    damage_the_end(dir);
    journal_remake(dir).unwrap();
}

/// `tadoru zone journal remake example-test`, with the server stopped, on the disk as it is, or why
/// the remake refuses it.
pub(super) fn journal_remake(
    dir: &tempfile::TempDir,
) -> Result<(), crate::command::JournalCommandError> {
    let manager = ConfigManager::open(&crate::command::tests::roots_of(dir)).unwrap();
    let crate::command::remake::RemakeDecision::Remake(remake) = manager.decide_remake(&id())?
    else {
        panic!("a remake");
    };
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let command = CommandId::new("remake-1").unwrap();
    manager
        .make_remake(
            remake,
            &by_operator(&command, &origin, "zone journal remake example-test"),
        )
        .map(|_| ())
}

/// Append a whole frame of the command whose digest is `digest` at `sequence` of the journal of
/// example-test, with no record, at the serial of its last frame.
fn append_frame(dir: &tempfile::TempDir, sequence: u64, digest: [u8; 16]) {
    let path = journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let serial = zone::journal::read(&bytes)
        .unwrap()
        .transactions
        .last()
        .map_or(0, |(transaction, _)| transaction.serial_after);
    zone::journal::Transaction {
        kind: zone::journal::Kind::Change,
        sequence,
        serial_before: serial,
        serial_after: serial,
        time: 190,
        command: digest,
        removed: Vec::new(),
        added: Vec::new(),
    }
    .write(&mut bytes)
    .unwrap();
    std::fs::write(&path, bytes).unwrap();
}

/// The row of `key` as the ledger holds it after the start.
pub(super) fn row(manager: &ConfigManager, key: &state::RecordKey) -> state::RecordChange {
    manager.control.record_change_of(key).unwrap().unwrap()
}

/// Each pending row that the start can decide, from the journal of its zone after a crash of its
/// landing, and what an operator did with the server stopped (ADR-095 Decision 6 step 1, as
/// ADR-170 amends it): `failed` with `not-in-journal` where no frame of it is at its place, or
/// another command's, `unknown` after a cut below its place or a remake, and pending where its
/// frame is there, through a cut that kept it too, or where the running revision does not read its
/// journal. A settled row frees its zone, and a repeat of its key gets the stored answer.
#[test]
fn each_pending_row_is_decided_from_its_journal() {
    enum Then {
        Failed(&'static str),
        Unknown,
        Pending,
    }
    for (case, step, then) in [
        ("no frame", LandStep::Row, Then::Failed(NO_FRAME)),
        ("another frame", LandStep::Row, Then::Failed(OTHER_FRAME)),
        ("a cut below", LandStep::Append, Then::Unknown),
        ("a remake", LandStep::Append, Then::Unknown),
        ("its frame", LandStep::Append, Then::Pending),
        ("its frame, cut at it", LandStep::Append, Then::Pending),
        ("a listed zone", LandStep::Row, Then::Pending),
    ] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed(&manager, "k1", step);
        match case {
            // The rollback makes a revision that lists the zone, as a restore does.
            "a listed zone" => {
                crate::command::updates::tests::generation(
                    &manager,
                    "back",
                    crate::Payload::Rollback { to: 1 },
                    250,
                );
                drop(manager);
            }
            _ => drop(manager),
        }
        match case {
            "another frame" => append_frame(&dir, 2, [9; 16]),
            "a cut below" => cut_at(&dir, 1),
            "a remake" => remade(&dir),
            "its frame, cut at it" => cut_at(&dir, 2),
            _ => {}
        }
        let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
        assert!(
            recovered.stopped.is_empty(),
            "{case}: {:?}",
            recovered.stopped
        );
        let settled = row(&manager, &key);
        let kept = manager.control.get(&command).unwrap().unwrap();
        let repeat = answer(&manager, &submission("example-test", "k1", None, "op"), 300);
        let stored = |rule: &str| {
            matches!(&repeat, RecordChangeAnswer::Stored(stored) if stored.status == 500
                && String::from_utf8_lossy(&stored.body).contains(&format!("\"rule\":\"{rule}\"")))
        };
        match then {
            Then::Failed(problem) => {
                assert!(
                    matches!(settled.result(), state::RecordResult::Settled {
                        settled: state::RecordSettled::Failed { place, .. }, ..
                    } if place.place().sequence == 2),
                    "{case}: {:?}",
                    settled.result()
                );
                assert_eq!(kept.state, CommandState::Failed, "{case}");
                assert_eq!(kept.problem.as_deref(), Some(problem), "{case}");
                assert!(stored("not-in-journal"), "{case}: {repeat:?}");
                assert_eq!(recovered.settled, std::slice::from_ref(&command), "{case}");
                assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            }
            Then::Unknown => {
                assert!(
                    matches!(
                        settled.result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Unknown { .. },
                            ..
                        }
                    ),
                    "{case}: {:?}",
                    settled.result()
                );
                assert_eq!(
                    kept.problem,
                    Some(format!("the outcome is not known: {DROPPED}")),
                    "{case}"
                );
                assert!(stored("unknown"), "{case}: {repeat:?}");
                assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            }
            Then::Pending => {
                assert!(
                    matches!(settled.result(), state::RecordResult::Pending { .. }),
                    "{case}"
                );
                assert_eq!(kept.state, CommandState::Received, "{case}");
                assert_eq!(
                    recovered.owed_records,
                    std::slice::from_ref(&command),
                    "{case}"
                );
                assert!(recovered.settled.is_empty(), "{case}");
                assert!(
                    matches!(&repeat, RecordChangeAnswer::Again { status: 503, .. }),
                    "{case}: {repeat:?}"
                );
            }
        }
    }
}

/// A pending row of example-test under `key` at `sequence` of the journal of its file, as a
/// landing makes it before its append, under the revision that `live` serves. Gives its key and
/// its command.
pub(super) fn pending_at(
    manager: &ConfigManager,
    dir: &tempfile::TempDir,
    live: &crate::live::Live,
    key: &str,
    sequence: u64,
) -> (state::RecordKey, CommandId) {
    let place = state::JournalPlace {
        journal: file_journal(dir),
        sequence,
    };
    pending_in(manager, live, "example-test", key, place)
}

/// A pending row of zone `zone` under `key` at `place`, under the revision that `live` serves.
pub(super) fn pending_in(
    manager: &ConfigManager,
    live: &crate::live::Live,
    zone: &str,
    key: &str,
    place: state::JournalPlace,
) -> (state::RecordKey, CommandId) {
    let revision = live.snapshot().revision;
    let sent = submission(zone, key, None, "op");
    let state::RecordStart::Pending { outcomes, .. } =
        crate::command::record_submit::tests::pending()
    else {
        unreachable!("pending() is pending");
    };
    let place = state::RecordPlace::new(place).unwrap();
    let request = state::RecordRequest {
        key: sent.key(),
        caller: "acct-1",
        fingerprint: sent.change().fingerprint(),
        precondition: None,
        revision,
        zone,
        user: "op",
        counts_shared_quotas: true,
        summary: "a change that waits",
    };
    let started = manager
        .control
        .start_record_change(
            &request,
            &crate::command::record_submit::RECORD_LIMITS,
            &manager.journal_bases(revision).unwrap(),
            210,
            |_| state::RecordStart::Pending { place, outcomes },
        )
        .unwrap();
    let state::RecordStarted::New(command) = started else {
        panic!("{started:?}");
    };
    (sent.key(), command)
}

/// Two pending rows of one zone are decided neither, though neither has its frame: one entry of
/// the barrier holds one result, so a settlement of one would free the zone while the other waits.
#[test]
fn two_pending_rows_of_one_zone_are_decided_neither() {
    let (dir, manager, live) = two_zones();
    let (first, _) = crashed(&manager, "k1", LandStep::Row);
    let (second, _) = pending_at(&manager, &dir, &live, "k2", 3);
    drop((manager, live));
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.settled.is_empty());
    assert_eq!(recovered.owed_records.len(), 2);
    for key in [first, second] {
        assert!(matches!(
            row(&manager, &key).result(),
            state::RecordResult::Pending { .. }
        ));
    }
}
