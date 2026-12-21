//! The change of records that lands (steps 13 to 17), the results of a change of records that this
//! process owes, the stop of a zone whose row and journal disagree, and the one settlement helper.

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use tadoru_core::CommandId;

use super::super::record_answer;
use super::super::record_change::RecordSubmission;
use super::super::updates::{Append, AppendStage, Before, Bound, Head, Served};
use super::ConfigManager;
use super::RecordChangeAnswer;
use super::{answer_of, repeat_of, request_of};

mod owed;

pub(in crate::command) use owed::Barrier;
#[cfg(test)]
pub(in crate::command) use owed::{LEDGER_FAILS, TRIED_UNDER_LOCK};

/// A result of a change of records of this process that the ledger does not hold yet: the key
/// and the command of its row, and what is owed. Only the steps of the change make one, from the
/// journal as it stood before the append ([`Before`]) or the change as it is served ([`Served`]),
/// so the head that the zone holds for it follows from what the journal holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct OwedResult {
    key: state::RecordKey,
    command: CommandId,
    kind: OwedKind,
    /// Whether a try that left it owed was logged: one warning for each entry.
    warned: bool,
}

/// What a result of this process owes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwedKind {
    /// An append that did not settle: its write or its sync failed at `stage`, so the frame at the
    /// place after `before` can be whole on the disk, short, or not there. A sync that failed
    /// never becomes `applied`.
    Append { before: Before, stage: AppendStage },
    /// A settlement `applied` of the change `served` that the ledger did not take. Where
    /// `witnessed`, the highest sequence of the journal took its place.
    Applied {
        served: Served,
        version: state::RecordsVersion,
        body: state::AnswerBody,
        witnessed: bool,
    },
    /// A settlement `failed` of an append that the journal refused, which the ledger did not
    /// take. Nothing was written, so the journal stands as `before`.
    Refused {
        before: Before,
        status: state::ProblemStatus,
        problem: String,
        body: state::AnswerBody,
    },
    /// A change served with no version known, so nothing is settled yet.
    Landed { served: Served },
}

impl OwedResult {
    /// The result `kind` of the row of `key` and `command`.
    fn new(key: state::RecordKey, command: CommandId, kind: OwedKind) -> Self {
        Self {
            key,
            command,
            kind,
            warned: false,
        }
    }

    /// The head that a try that settles puts back, under the revision of the row: the change of an
    /// `applied` or of a change with no version known, or the journal before a refused append or an
    /// append that did not settle. Its journal names the life of the zone that owes the result.
    fn restore(&self) -> Head {
        match &self.kind {
            OwedKind::Append { before, .. } | OwedKind::Refused { before, .. } => before.head(),
            OwedKind::Applied { served, .. } | OwedKind::Landed { served } => served.head(),
        }
    }

    /// An append of the row of `key` and `command`, at the place after `before`, that failed at
    /// `stage`.
    pub(super) fn append(
        key: state::RecordKey,
        command: CommandId,
        before: Before,
        stage: AppendStage,
    ) -> Self {
        Self::new(key, command, OwedKind::Append { before, stage })
    }

    /// The change `served` of the row of `key` and `command`, whose version is not known.
    pub(super) fn landed(key: state::RecordKey, command: CommandId, served: Served) -> Self {
        Self::new(key, command, OwedKind::Landed { served })
    }

    /// Whether the try of a generation settles it, or tries to: every result but an append that
    /// did not settle, which `try_owed` holds as it is.
    pub(in crate::command) fn tries(&self) -> bool {
        !matches!(self.kind, OwedKind::Append { .. })
    }

    /// The command whose result is owed.
    pub(in crate::command) fn command(&self) -> &CommandId {
        &self.command
    }

    /// The version and the body of a settlement `applied` that the ledger did not take, as the
    /// live change built them, for a test that holds a recovered answer to it.
    #[cfg(test)]
    pub(in crate::command) fn applied_for_tests(
        &self,
    ) -> Option<(state::RecordsVersion, state::AnswerBody)> {
        match &self.kind {
            OwedKind::Applied { version, body, .. } => Some((*version, body.clone())),
            _ => None,
        }
    }

    /// What is owed, in the words of the barrier.
    pub(in crate::command) fn what(&self) -> &'static str {
        match self.kind {
            OwedKind::Append { .. } => "whose append to the journal did not settle",
            OwedKind::Applied { .. } | OwedKind::Refused { .. } => {
                "whose settlement the ledger did not take"
            }
            OwedKind::Landed { .. } => "which the zone serves with no version known",
        }
    }

    /// The head that the zone holds while it owes the result. An append that did not settle holds
    /// it `Unsettled` at the journal before it. A settlement `applied` whose witness landed keeps
    /// the head at the change, as step 17 says, and one with no witness, like a change with no
    /// version, holds it `Unsettled` at the change. A refused append keeps the head before.
    fn held_head(&self) -> Head {
        match &self.kind {
            OwedKind::Append { before, .. } => Head::Unsettled {
                known: before.place(),
            },
            OwedKind::Applied {
                served,
                witnessed: true,
                ..
            } => served.head(),
            OwedKind::Applied { served, .. } | OwedKind::Landed { served } => Head::Unsettled {
                known: served.place(),
            },
            OwedKind::Refused { before, .. } => before.head(),
        }
    }
}

/// The answer of a result that is owed: `503` `unsettled` with its command.
pub(super) fn owed_answer(command: &CommandId) -> RecordChangeAnswer {
    RecordChangeAnswer::Again {
        status: 503,
        rule: Some("unsettled"),
        detail: format!(
            "the request {command} under this key owes its result, and its zone takes no change \
             until the result is settled"
        ),
        retry_after: None,
        command: Some(command.clone()),
    }
}

impl ConfigManager {
    /// Hold the zone of the pending row of `command`, at a place of `journal`, which another writer
    /// of the ledger started and this process found under the lock, as owing its result: a row that
    /// this process did not make, so only a start decides it (`Owed::Started`). The zone is the one
    /// that the ledger gives for the command, where it gives exactly one and the journal of the row
    /// is of it, as the start decides it. Anything else holds every zone. A zone that owes a result
    /// already keeps it. The head of the zone is then `Unsettled` at what it serves.
    pub(super) fn hold_pending(&self, command: &CommandId, journal: [u8; 16]) {
        let id = match self.control.zones_of(command).as_deref() {
            Ok([zone]) => zone::ZoneId::new(zone)
                .ok()
                .filter(|id| self.journal_is_of(journal, id)),
            _ => None,
        };
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(id.clone())
            .or_insert_with(|| {
                tracing::warn!(zone = ?id, %command, "a change of records of another writer is pending, so its zone takes no change of its journal until a start decides it");
                crate::command::Owed::started(command.clone(), crate::command::Until::NextStart)
            });
        self.hold_owed_heads();
    }

    /// Hold every zone for a row of `record_changes` that a lookup under the lock could not read,
    /// named `row` by the store: nothing says which journal it can change, so no writer of any
    /// journal passes until a start reads the ledger. Every head is then `Unsettled` at what it
    /// serves. An entry for every zone that is there already stays.
    pub(super) fn hold_unread(&self, row: &str) {
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(None)
            .or_insert_with(|| {
                tracing::error!(%row, "a row of a change of records does not read, so every zone takes no change of its journal until a start reads the ledger");
                crate::command::Owed::Unread {
                    row: row.to_owned(),
                }
            });
        self.hold_owed_heads();
    }

    /// Hold zone `id` as owing `owed`, with the head that it holds, so a generation holds the
    /// zone, and every writer of its journal meets the barrier. A zone has one entry at most,
    /// because every path that writes one passed the barrier first. Where one is there all the
    /// same, the first entry and the head stay, and the second is logged.
    pub(super) fn owe(&self, id: &zone::ZoneId, owed: OwedResult) {
        let mut held = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(first) = held.get(&Some(id.clone())) {
            tracing::error!(zone = %id, first = ?first.command(), second = %owed.command(), "a zone that owes a result owes a second one, and keeps the first");
            return;
        }
        tracing::error!(zone = %id, command = %owed.command(), "a change of records owes its result, and its zone takes no change of its journal until it is settled");
        self.set_head(id, owed.held_head());
        held.insert(
            Some(id.clone()),
            crate::command::Owed::Result(Box::new(owed)),
        );
    }
}

impl crate::command::Locked<'_> {
    /// Stop zone `id` in this process for `reason`, as the start stops a zone whose journal does
    /// not read: it answers SERVFAIL, takes no change, and the health report names it, until the
    /// process ends. The zone goes to the query path stopped, through its hook. The other zones go
    /// on. Called under the lock of the applier, which holds every other publish back.
    pub(in crate::command) fn stop_zone(&self, id: &zone::ZoneId, reason: &str) {
        let reason: Arc<str> = Arc::from(reason);
        tracing::error!(zone = %id, %reason, "the zone is stopped");
        self.zone_book().stop(id, Arc::clone(&reason));
        if let Some(Head::At { place, .. }) = self.head(id) {
            self.set_head(id, Head::Unsettled { known: place });
        }
        if let Some(live) = &self.live {
            let published = live.snapshot();
            live.publish_zones(
                Arc::new(published.zones.with_stopped(&[(id.clone(), reason)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit.commit_zones(zones);
                    }
                },
            );
        }
    }
}

/// The detail of the stored answer of an append that the journal refused. It is fixed, so the
/// bytes that a repeat of the key gives name no file of the state root. The reason of the
/// journal goes into the problem of the command and the log.
const APPEND_REFUSED: &str = "the journal refused the change before it wrote anything";

/// What a settlement came to.
#[derive(Debug)]
pub(super) enum Settled {
    /// The row is settled as asked: now, before, or by a commit that answered with an error.
    Done(Box<state::RecordChange>),
    /// The ledger did not take the settlement, and the row is pending. The result is owed.
    Owed,
    /// The ledger and this process disagree, so the zone is stopped. The reason names the
    /// command.
    Invariant(String),
}

/// The row that a settlement is of: its key and its command, its zone, and the journal as it
/// stood before its append, which gives the place of its row and its revision.
pub(super) struct Settling<'a> {
    key: state::RecordKey,
    command: &'a CommandId,
    zone: &'a zone::ZoneId,
    before: Before,
}

impl<'a> Settling<'a> {
    pub(super) fn new(
        key: state::RecordKey,
        command: &'a CommandId,
        zone: &'a zone::ZoneId,
        before: Before,
    ) -> Self {
        Self {
            key,
            command,
            zone,
            before,
        }
    }
}

/// What a row settles to: `applied` with the change as it is served, or `failed` for an append
/// that the journal refused, which wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Settlement {
    Applied {
        served: Served,
        version: state::RecordsVersion,
        body: state::AnswerBody,
    },
    Refused {
        status: state::ProblemStatus,
        problem: String,
        body: state::AnswerBody,
    },
}

impl Settlement {
    /// The settlement as the ledger takes it.
    fn of_ledger(&self) -> state::RecordSettlement {
        match self {
            Settlement::Applied { version, body, .. } => state::RecordSettlement::Applied {
                version: Some(*version),
                body: body.clone(),
            },
            Settlement::Refused {
                status,
                problem,
                body,
            } => state::RecordSettlement::Failed {
                status: *status,
                problem: problem.clone(),
                body: body.clone(),
            },
        }
    }
}

/// A fault that a test puts in the next settlement of its thread.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(in crate::command) enum Fault {
    /// The first settlement commits, and its call answers with an error.
    AfterCommit,
    /// The first settlement does not reach the ledger. The second does.
    FirstFails,
    /// Neither settlement reaches the ledger.
    BothFail,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to move the next append of a change one place past its row, which the
    /// journal refuses as no check before the row foresaw.
    pub(super) static APPEND_ASTRAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by a test to make the next version after a change not known.
    pub(super) static NO_VERSION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set by a test to end the next landing right after a step, as a crash of the process
    /// leaves it: nothing after the step is written, and the test drops the manager.
    pub(in crate::command) static CRASH_AFTER: std::cell::Cell<Option<LandStep>> =
        const { std::cell::Cell::new(None) };
    /// Set by a test to make the next landing panic right after a step, as a defect of this build
    /// would, so the test sees what the catch of the change holds.
    pub(in crate::command) static PANIC_AFTER: std::cell::Cell<Option<LandStep>> =
        const { std::cell::Cell::new(None) };
    /// What a test runs once after the version of a landing is read and before its settlement,
    /// under the lock, as a reader of the view would see the zone then.
    pub(super) static AFTER_VERSION: std::cell::RefCell<Option<super::BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
    /// What a test runs once after the journal of a landing is made and before its start, as
    /// another writer of the ledger would.
    pub(super) static BEFORE_START: std::cell::RefCell<Option<super::BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
    pub(in crate::command) static FAULT: std::cell::Cell<Option<Fault>> =
        const { std::cell::Cell::new(None) };
    /// Set by a test to make the next witness of an owed `applied` fail.
    pub(super) static FAULT_WITNESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A step of a landing after which a test makes the process crash.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum LandStep {
    /// The journal is made, and the row is not.
    Journal,
    /// The row of the serial witness is written, and the pending row is not.
    SerialWitness,
    /// The pending row is written, and the append is not.
    Row,
    /// The frame is appended and synced, and the zone is not published.
    Append,
    /// The settlement did not land, and the highest witness of its place did; the result is not
    /// owed yet.
    Witness,
    /// The settlement landed, and the landing has not answered: a test panics here, to see that the
    /// catch of the change holds nothing.
    Settled,
}

/// Whether a test asked the landing to crash right after `step`.
#[cfg(test)]
fn crashes_after(step: LandStep) -> bool {
    if PANIC_AFTER.with(|panic| panic.get() == Some(step)) {
        PANIC_AFTER.with(|panic| panic.set(None));
        panic!("a panic of a test after {step:?}");
    }
    CRASH_AFTER.with(|crash| {
        let now = crash.get() == Some(step);
        if now {
            crash.set(None);
        }
        now
    })
}

/// The error of a fault of a test.
#[cfg(test)]
fn fault_error() -> state::StoreError {
    state::StoreError::Failed {
        operation: "settling a record change",
        problem: String::from("a fault of a test"),
    }
}

/// The settlement of an append that the journal refused after the pending row, for the reason
/// `reason`: `failed`, with the stored `500` `append-refused`, "The journal took no change". The
/// detail of the answer is fixed. The reason is the problem of the command.
pub(super) fn append_refused(
    command: &CommandId,
    reason: &str,
) -> Result<Settlement, RecordChangeAnswer> {
    let internal = |detail: &str| RecordChangeAnswer::Internal {
        rule: "internal",
        detail: detail.to_owned(),
    };
    let body = record_answer::problem_body("append-refused", 500, APPEND_REFUSED, command, None)
        .and_then(state::AnswerBody::new)
        .ok_or_else(|| internal("the answer of a refused append does not build"))?;
    let status = state::ProblemStatus::new(500)
        .ok_or_else(|| internal("500 is no status of a stored problem"))?;
    Ok(Settlement::Refused {
        status,
        problem: reason.to_owned(),
        body,
    })
}

/// The answer of a settlement of the row of `submission` and of `command`: the answer that the row
/// keeps, `503` `unsettled` with the command where the result is owed, and `500` `internal` where
/// the ledger and this process disagree.
pub(super) fn settled_answer(
    settled: Settled,
    submission: &RecordSubmission,
    command: &CommandId,
) -> RecordChangeAnswer {
    let change = submission.change();
    match settled {
        Settled::Done(row) => answer_of(repeat_of(
            Some(&*row),
            change.caller().as_str(),
            change.fingerprint(),
        ))
        .unwrap_or_else(|| RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from("the settled row answers nothing"),
        }),
        Settled::Owed => owed_answer(command),
        Settled::Invariant(reason) => RecordChangeAnswer::Internal {
            rule: "internal",
            detail: reason,
        },
    }
}

/// The reason of the stop of a zone where the ledger and this process disagree on the change of
/// records `command`, as `what` says. The next start reads the zone again, and checks each row of
/// a change of records against its journal.
fn stop_reason(command: &CommandId, what: &str) -> String {
    format!(
        "the ledger and this process disagree on the change of records {command}: {what}. The \
         zone answers SERVFAIL and takes no change until the server stops, and the next start \
         reads the zone again"
    )
}

/// What one call of the settlement of the ledger came to, where it says: done, or the ledger and
/// this process disagree, with what it holds. `None` for an error that does not say whether it
/// committed.
fn decided(
    settled: Result<state::SettledRecordChange, state::StoreError>,
) -> Option<Result<state::RecordChange, String>> {
    match settled {
        Ok(state::SettledRecordChange::Now(row) | state::SettledRecordChange::Already(row)) => {
            Some(Ok(row))
        }
        Ok(state::SettledRecordChange::Otherwise(row)) => {
            Some(Err(format!("the ledger holds it {}", settled_words(&row))))
        }
        Ok(state::SettledRecordChange::Gone) => Some(Err(String::from(
            "the ledger holds no row of it under its key",
        ))),
        Err(error @ state::StoreError::PlaceHeld { .. }) => Some(Err(error.to_string())),
        Err(_) => None,
    }
}

/// How the ledger holds `row`, in words: pending, or settled with its result and its status.
/// The body of the answer stays out, so a reason is short and names no bytes of an answer.
pub(in crate::command) fn settled_words(row: &state::RecordChange) -> String {
    match row.result() {
        state::RecordResult::Pending { .. } => String::from("pending"),
        state::RecordResult::Settled { settled, .. } => {
            let result = match settled {
                state::RecordSettled::Applied { .. } => "applied",
                state::RecordSettled::Unchanged { .. } => "unchanged",
                state::RecordSettled::NotHeld => "not held",
                state::RecordSettled::Refused { .. } => "refused",
                state::RecordSettled::Failed { .. } => "failed",
                state::RecordSettled::Unknown { .. } => "unknown",
            };
            format!("settled as {result} ({})", settled.status())
        }
    }
}

/// The place that `row` names in a journal, where it names one.
fn row_place(row: &state::RecordChange) -> Option<state::JournalPlace> {
    match row.result() {
        state::RecordResult::Pending { place, .. }
        | state::RecordResult::Settled {
            settled:
                state::RecordSettled::Applied { place, .. }
                | state::RecordSettled::Failed { place, .. }
                | state::RecordSettled::Unknown { place },
            ..
        } => Some(place.place()),
        state::RecordResult::Settled { .. } => None,
    }
}

/// What a change that acts takes into its landing, once every check before its rows passed:
/// the submission, the revision and the limits, the bases of the journals read for the request,
/// the time of the steps under the lock, the bound of its journal, its outcomes, its serials
/// before and after, the change itself, the zones to publish, the carried bound of the room, and
/// the live pointer.
pub(super) struct Landing<'a> {
    pub(super) submission: &'a RecordSubmission,
    pub(super) within: (u64, &'a state::RecordLimits),
    pub(super) bases: &'a state::JournalBases,
    pub(super) now: i64,
    pub(super) bound: Bound,
    pub(super) outcomes: state::RecordOutcomes,
    pub(super) serials: (Serial, Serial),
    pub(super) change: &'a zone::Change,
    pub(super) zones: zone::Zones,
    pub(super) carried: crate::command::zone_files::room::Carried,
    pub(super) live: &'a settings::live::Live,
    /// What the serial witness writes for the change: the row, written after step 13 and before
    /// step 14.
    pub(super) written: crate::command::witness::Written,
    /// The lists that the publish starts empty, whose lines go out once the change serves.
    pub(super) emptied: crate::command::witness::lists::EmptiedLists,
}

impl crate::command::Locked<'_> {
    /// Land the change of `landing` (steps 13 to 17), under the lock of the applier:
    /// - step 13: the journal, made where the zone has none. The start of step 14 can
    ///   refuse after it only where a writer outside the lock of the applier changed the ledger
    ///   since the admission, which no writer of the rows of record changes does. The journal then
    ///   stays, empty: a valid state that serves nothing new, which the zone reads with no frame,
    ///   and the next change appends to it.
    /// - step 14: the pending row at the next place of the journal, with the bases of the
    ///   admission. A start that makes no row answers as the admission does.
    /// - step 15: the append at that place. A write or a sync that failed owes the result, with
    ///   the journal before it. A refusal that no check foresaw settles `failed` with the stored
    ///   `500` `append-refused`.
    /// - step 16: the publish, the head and the notes, as for an update.
    /// - step 17: the version after the change, from the view of the new head, and the settlement
    ///   `applied`. A version that is not known owes the result, and nothing is settled.
    pub(super) fn land(&self, landing: Landing<'_>) -> RecordChangeAnswer {
        let Landing {
            submission,
            within: (revision, limits),
            bases,
            now,
            bound,
            outcomes,
            serials,
            change,
            zones,
            carried,
            live,
            written,
            emptied,
        } = landing;
        let id = submission.change().zone();
        let internal = |detail: &str| RecordChangeAnswer::Internal {
            rule: "internal",
            detail: detail.to_owned(),
        };
        // Step 13.
        let mut journal = match bound {
            Bound::Journal(open) => open,
            Bound::None => match self.made_journal(id, revision) {
                Ok(open) => open,
                Err(failure) => return RecordChangeAnswer::again(failure.to_string()),
            },
        };
        #[cfg(test)]
        if let Some(before_start) = BEFORE_START.with(|hook| hook.borrow_mut().take()) {
            before_start(self);
        }
        #[cfg(test)]
        if crashes_after(LandStep::Journal) {
            return internal("a crash of a test");
        }
        // The row of the serial witness is the last write before the rows of the ledger and the
        // append. A failed row is a `503` that keeps nothing, so the same key
        // can land later. The journal of step 13 stays, empty, as after a refusal of step 14.
        if let crate::command::witness::Written::Row { row, .. } = &written
            && let Err(error) = self.write_writer_row(id, row)
        {
            return RecordChangeAnswer::again(format!(
                "the serial witness of zone {id} could not be written, so the change is not in \
                 the zone, and nothing is kept: {error}. Send it again with the same key"
            ));
        }
        #[cfg(test)]
        if crashes_after(LandStep::SerialWitness) {
            return internal("a crash of a test");
        }
        let before = journal.before(revision);
        let Some(intended) = before.intended() else {
            return internal("the journal is at the highest sequence there is");
        };
        let Some(place) = state::RecordPlace::new(intended) else {
            return internal("the journal is at the highest sequence that the ledger keeps");
        };
        // Step 14.
        let summary = submission.change().summary();
        let request = request_of(submission, revision, &summary);
        let started = self.control.start_record_change(
            &request,
            limits,
            bases,
            UnixSeconds::new(now),
            |_| state::RecordStart::Pending {
                place,
                outcomes: outcomes.clone(),
            },
        );
        let command = match started {
            Ok(state::RecordStarted::New(command)) => command,
            Ok(started) => return self.start_answer(started, submission),
            Err(error) => return self.locked_ledger(&error),
        };
        let of = Settling::new(submission.key(), &command, id, before);
        #[cfg(test)]
        if crashes_after(LandStep::Row) {
            return internal("a crash of a test");
        }
        // Step 15.
        #[allow(unused_mut)]
        let mut aimed = intended;
        #[cfg(test)]
        if APPEND_ASTRAY.with(|astray| astray.replace(false)) {
            aimed.sequence += 1;
        }
        let digest = super::super::updates::command_digest(&command);
        let (landed, history) = match journal.append_change_at(aimed, digest, serials, now, change)
        {
            Ok(appended) => appended,
            Err(Append::Io { stage, reason }) => {
                tracing::error!(%command, zone = %id, ?stage, %reason, "the append of a change of records did not settle");
                let owed = OwedResult::append(submission.key(), command.clone(), before, stage);
                self.owe(id, owed);
                return owed_answer(&command);
            }
            Err(Append::Refused(reason)) => {
                tracing::error!(%command, zone = %id, %reason, "the journal refused a change of records after its row");
                let settlement = match append_refused(&command, &reason) {
                    Ok(settlement) => settlement,
                    Err(answer) => {
                        // No answer of the refusal builds, so the row cannot settle: the zone
                        // stops, and a start reads it again.
                        self.stop_zone(
                            id,
                            &format!(
                                "the journal refused the change of records {command}, and its \
                                 answer does not build: {reason}. The next start reads the zone \
                                 again"
                            ),
                        );
                        return answer;
                    }
                };
                let settled = self.settle(&of, settlement, now);
                return settled_answer(settled, submission, &command);
            }
        };
        #[cfg(test)]
        if crashes_after(LandStep::Append) {
            return internal("a crash of a test");
        }
        // Step 16.
        let served = self.serve_append(
            live,
            id,
            zones,
            (&journal, revision),
            (landed, history),
            carried,
            None,
        );
        emptied.log(*self);
        if let crate::command::witness::Written::Row {
            moved: Some(moved), ..
        } = &written
        {
            crate::command::witness::log_moved(id, moved, serials.1);
        }
        // A zone with no update policy is checkpointed once it is quiet.
        if !self.has_policy(id) {
            self.note_quiet(id, landed, std::time::Instant::now());
        }
        // Step 17: the view of the new head names the version after the change.
        // The view is built and not stored: the view that readers see is stored as the lock goes,
        // whole, so no reader sees a version that the end of this change does not show.
        let version = self.built_view().and_then(|view| view.records_version(id));
        #[cfg(test)]
        let version = version.filter(|_| !NO_VERSION.with(|none| none.replace(false)));
        #[cfg(test)]
        if let Some(after_version) = AFTER_VERSION.with(|hook| hook.borrow_mut().take()) {
            after_version(self);
        }
        let built = version.as_deref().and_then(|version| {
            let octets = super::version_octets(version)?;
            let body = record_answer::change_body(
                &command,
                record_answer::ChangeResult::Applied {
                    version: Some(version),
                },
                &outcomes,
            );
            Some(Settlement::Applied {
                served,
                version: state::RecordsVersion::new(octets),
                body: state::AnswerBody::new(body)?,
            })
        });
        let Some(settlement) = built else {
            self.owe(
                id,
                OwedResult::landed(submission.key(), command.clone(), served),
            );
            return owed_answer(&command);
        };
        let settled = self.settle(&of, settlement, now);
        #[cfg(test)]
        if crashes_after(LandStep::Settled) {
            return internal("a crash of a test");
        }
        settled_answer(settled, submission, &command)
    }
}

impl crate::command::Locked<'_> {
    /// Settle the row of `of` as `settlement`, the one way every result of this process settles. An
    /// `applied` names the change as it is served, which must be the change of the row: at the
    /// place after the journal before it, under its revision, and the head that the zone serves
    /// now. Any other is refused before the ledger is asked, and the zone stops. A row that settled
    /// now or before is done. A row settled otherwise, a key with no row of the command, and a
    /// place that another command holds mean that the ledger and this process disagree: the zone is
    /// stopped. Any other error settles once more, which the store compares as it compares the
    /// first: done where the row holds the settlement, a disagreement where it holds another. A
    /// second error owes the result. For `applied`, the highest sequence of the journal is then
    /// written as its witness, as for an update. Called under the lock of the applier.
    pub(super) fn settle(&self, of: &Settling<'_>, settlement: Settlement, now: i64) -> Settled {
        if let Settlement::Applied { served, .. } = &settlement
            && (served.revision() != of.before.revision()
                || Some(served.place()) != of.before.intended()
                || self.head(of.zone) != Some(served.head()))
        {
            return self.disagree(
                of,
                served.place(),
                "the change that the zone serves is not the change of its row",
            );
        }
        // The row binds the change too: an `applied` settles the row at the place that the row
        // names, so the row must name the place after the journal before it, under its revision.
        // A row that names no place of it disagrees. A read that fails owes the result.
        if let Settlement::Applied { served, .. } = &settlement {
            match self
                .control
                .stored_record_change(&of.key, UnixSeconds::new(now))
            {
                Ok(Some(row))
                    if row.command() == of.command
                        && (row.revision() != of.before.revision()
                            || row_place(&row) != of.before.intended()) =>
                {
                    return self.disagree(
                        of,
                        served.place(),
                        "the row of the change names another place or another revision",
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(command = %of.command, zone = %of.zone, %error, "the row of a change of records does not read before its settlement");
                    return self.owe_settlement(of, settlement);
                }
            }
        }
        #[cfg(test)]
        let fault = FAULT.with(std::cell::Cell::take);
        let ledger = settlement.of_ledger();
        let call = |first: bool| {
            #[cfg(test)]
            match (fault, first) {
                (Some(Fault::FirstFails), true) | (Some(Fault::BothFail), _) => {
                    return Err(fault_error());
                }
                _ => {}
            }
            let settled = self.control.settle_record_change(
                &of.key,
                of.command,
                UnixSeconds::new(now),
                |_| ledger.clone(),
            );
            #[cfg(test)]
            if let (Some(Fault::AfterCommit), true, Ok(_)) = (fault, first, &settled) {
                return Err(fault_error());
            }
            let _ = first;
            settled
        };
        let Some(outcome) = decided(call(true)).or_else(|| decided(call(false))) else {
            return self.owe_settlement(of, settlement);
        };
        match outcome {
            Ok(row) => Settled::Done(Box::new(row)),
            Err(what) => {
                let known = match &settlement {
                    Settlement::Applied { served, .. } => served.place(),
                    Settlement::Refused { .. } => of.before.place(),
                };
                self.disagree(of, known, &what)
            }
        }
    }
}

impl ConfigManager {
    /// The settlement of `of` as owed: the witness of `applied`, then the entry.
    fn owe_settlement(&self, of: &Settling<'_>, settlement: Settlement) -> Settled {
        tracing::error!(command = %of.command, zone = %of.zone, "the ledger did not take the settlement of a change of records");
        let kind = match settlement {
            Settlement::Applied {
                served,
                version,
                body,
            } => {
                #[cfg(test)]
                let witness = match FAULT_WITNESS.with(|fault| fault.replace(false)) {
                    true => Err(fault_error()),
                    false => self.control.record_highest(served.place()),
                };
                #[cfg(not(test))]
                let witness = self.control.record_highest(served.place());
                if let Err(error) = &witness {
                    tracing::error!(command = %of.command, zone = %of.zone, %error, "the ledger did not take the witness of a change of records either");
                }
                #[cfg(test)]
                if witness.is_ok() && crashes_after(LandStep::Witness) {
                    return Settled::Owed;
                }
                OwedKind::Applied {
                    served,
                    version,
                    body,
                    witnessed: witness.is_ok(),
                }
            }
            Settlement::Refused {
                status,
                problem,
                body,
            } => OwedKind::Refused {
                before: of.before,
                status,
                problem,
                body,
            },
        };
        self.owe(of.zone, OwedResult::new(of.key, of.command.clone(), kind));
        Settled::Owed
    }
}

impl crate::command::Locked<'_> {
    /// The ledger and this process disagree on the row of `of`, as `what` says: stop its zone,
    /// with its head `Unsettled` at `known`. The next start reads the zone again, and checks each
    /// row against its journal.
    fn disagree(&self, of: &Settling<'_>, known: state::JournalPlace, what: &str) -> Settled {
        let (command, zone) = (of.command, of.zone);
        let reason = stop_reason(command, what);
        tracing::error!(%command, %zone, %what, "a change of records and the ledger disagree");
        self.set_head(zone, Head::Unsettled { known });
        self.stop_zone(zone, &reason);
        Settled::Invariant(reason)
    }
}

#[cfg(test)]
impl ConfigManager {
    /// Owe a change of zone `id` served at `head` with no version known, whose row and command the
    /// audit took, for a test of a writer of another module: its try reads both gone, and settles
    /// it with no write of the ledger, with the head back at `head`.
    #[allow(clippy::unwrap_used)]
    pub(in crate::command) fn owe_audited_change_for_tests(&self, id: &zone::ZoneId, head: Head) {
        let key = super::tests::submission(id.as_str(), "owed", None, "op").key();
        let command = key.command([3; 16]).unwrap();
        self.owe(id, OwedResult::landed(key, command, Served::forged(head)));
    }

    /// Owe the settlement `failed` of a change of zone `id` under the key `key`, whose append the
    /// journal refused and which the ledger did not take, for a test of a writer of another
    /// module: a pending row at the place after the journal as it stands, and its command at
    /// `received`, as a landing leaves them. Its try writes the settlement to the ledger. The key
    /// of its row comes back.
    #[allow(clippy::unwrap_used)]
    pub(in crate::command) fn owe_refused_change_for_tests(
        &self,
        id: &zone::ZoneId,
        key: &str,
    ) -> state::RecordKey {
        let held = self.hold_applying().unwrap();
        let revision = self.live.as_ref().unwrap().snapshot().revision;
        let Ok(Bound::Journal(open)) =
            self.bound_reading(id, revision.value(), &std::cell::Cell::new(false))
        else {
            panic!("zone {id} has no journal");
        };
        let before = open.before(revision.value());
        let sent = super::tests::submission(id.as_str(), key, None, "op");
        let state::RecordStart::Pending { outcomes, .. } = super::tests::pending() else {
            unreachable!("pending() is pending");
        };
        let place = state::RecordPlace::new(before.intended().unwrap()).unwrap();
        let state::RecordStarted::New(command) = super::tests::start(self, &sent, 110, |_| {
            state::RecordStart::Pending { place, outcomes }
        }) else {
            panic!("a new row");
        };
        let settlement = append_refused(&command, "a test refuses the append").unwrap();
        FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
        let of = Settling::new(sent.key(), &command, id, before);
        assert!(matches!(
            held.locked().settle(&of, settlement, 120),
            Settled::Owed
        ));
        sent.key()
    }
}

/// A zone with a pending change of records whose change the test lands for real: appended,
/// published and served, as the change that lands does it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fixture {
    use std::sync::Arc;

    use super::super::super::record_change::RecordSubmission;
    use super::super::tests::{first_journal, pending_at, start, submission};
    use super::*;
    use crate::command::journal::updates::tests::{add_room_zone, serving_with};
    use crate::command::journal::updates::{Bound, Writing, ZoneState};

    /// The zones that the hook of the query path took, in order.
    pub(super) type Taken = Arc<std::sync::Mutex<Vec<Arc<zone::Zones>>>>;

    /// A zone served at its journal after one update, with a pending row of the key `k1` at the
    /// next place of that journal, the journal before it, and the zones that the hook of the query
    /// path took. With `other`, the server holds `other.test` too.
    pub(super) struct Pending {
        pub(super) _dir: tempfile::TempDir,
        pub(super) manager: ConfigManager,
        pub(super) live: Arc<settings::live::Live>,
        pub(super) taken: Taken,
        pub(super) sent: RecordSubmission,
        pub(super) command: CommandId,
        pub(super) journal: [u8; 16],
        pub(super) revision: u64,
        pub(super) before: Before,
        pub(super) id: zone::ZoneId,
    }

    pub(super) fn pending_row(other: bool) -> Pending {
        let taken: Taken = Arc::default();
        let hook = Arc::clone(&taken);
        let (dir, manager, live) = serving_with(|manager| {
            manager.with_zones_commit(Box::new(move |zones: &Arc<zone::Zones>| {
                hook.lock().unwrap().push(Arc::clone(zones));
            }))
        });
        if other {
            add_room_zone(&manager);
        }
        let (journal, revision) = first_journal(&manager);
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(command) =
            start(&manager, &sent, 110, |_| pending_at(journal))
        else {
            panic!("a new row");
        };
        let id = zone::ZoneId::new("example-test").unwrap();
        let before = open_of(&manager, &id, revision).before(revision);
        assert_eq!(before.intended().map(|place| place.sequence), Some(2));
        Pending {
            _dir: dir,
            manager,
            live,
            taken,
            sent,
            command,
            journal,
            revision,
            before,
            id,
        }
    }

    /// The journal of zone `id`, open as the change that lands opens it.
    fn open_of(
        manager: &ConfigManager,
        id: &zone::ZoneId,
        revision: u64,
    ) -> crate::command::journal::updates::OpenJournal {
        match manager.bound_reading(id, revision, &std::cell::Cell::new(false)) {
            Ok(Bound::Journal(open)) => open,
            Ok(Bound::None) => panic!("no journal"),
            Err(error) => panic!("{error}"),
        }
    }

    impl Pending {
        pub(super) fn open(&self) -> crate::command::journal::updates::OpenJournal {
            open_of(&self.manager, &self.id, self.revision)
        }

        /// The change of the row, planned, appended at its place, published and served, as the
        /// change that lands does it.
        pub(super) fn land(&self) -> Served {
            let applying = self.manager.hold_applying().unwrap();
            let published = self.live.snapshot();
            let zone = published
                .zones
                .iter()
                .find(|zone| zone.id() == &self.id)
                .unwrap();
            let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(115);
            let ttl = dns_proto::Ttl::new(3600).unwrap();
            let Ok(zone::Edited::Applied { applied, .. }) = zone.edit(
                self.sent.change().edit(),
                zone::SerialScheme::Increment,
                zone::AddLifetimes::new(ttl),
                at,
            ) else {
                panic!("the change acts");
            };
            let held = self
                .manager
                .held_replays(&applying, Writing::RecordChange, &self.id)
                .unwrap();
            let (carried, None) = applying
                .locked()
                .room_after(&self.id, (zone, &applied.zone), &applied.change, &published)
                .unwrap()
            else {
                panic!("room");
            };
            let zones = self
                .manager
                .set_with(&published, held, applied.zone.clone())
                .unwrap();
            let mut open = self.open();
            let digest = crate::command::journal::updates::command_digest(&self.command);
            let serials = (zone.soa().serial, applied.zone.soa().serial);
            let (place, history) = open
                .append_change_at(
                    self.before.intended().unwrap(),
                    digest,
                    serials,
                    115,
                    &applied.change,
                )
                .unwrap();
            let served = applying.locked().serve_append(
                &self.live,
                &self.id,
                zones,
                (&open, self.revision),
                (place, history),
                carried,
                None,
            );
            assert!(self.serves("h0.example.test."));
            served
        }

        pub(super) fn serves(&self, owner: &str) -> bool {
            let name = dns_proto::Name::from_text(owner).unwrap();
            self.live
                .load()
                .zones
                .iter()
                .any(|zone| zone.holds().any(|record| record.name == name))
        }

        pub(super) fn owed(&self) -> Option<crate::command::Owed> {
            self.manager
                .owed
                .lock()
                .unwrap()
                .get(&Some(self.id.clone()))
                .cloned()
        }

        pub(super) fn state(&self, id: &zone::ZoneId) -> Option<(ZoneState, String)> {
            self.manager
                .zones()
                .zone_states(&self.live.snapshot())
                .into_iter()
                .find(|(zone, _, _)| zone == id)
                .map(|(_, state, reason)| (state, reason.to_string()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod owed_tests {
    use super::fixture::pending_row;
    use super::*;
    use crate::command::journal::updates::tests::{add, command as update};

    /// An append that did not settle holds the head `Unsettled` at the journal before it, and a
    /// change served with no version known at the change. The barrier names the command and the
    /// kind, and meets a client update. A second result owed for the zone keeps the first and its
    /// head.
    #[test]
    fn an_owed_append_and_a_landed_change_hold_the_zone() {
        for kind in ["append", "landed"] {
            let row = pending_row(false);
            let (owed, known) = match kind {
                "append" => (
                    OwedResult::append(
                        row.sent.key(),
                        row.command.clone(),
                        row.before,
                        AppendStage::Sync,
                    ),
                    row.before.place(),
                ),
                _ => {
                    let served = row.land();
                    (
                        OwedResult::landed(row.sent.key(), row.command.clone(), served),
                        served.place(),
                    )
                }
            };
            row.manager.owe(&row.id, owed.clone());
            let (command, reason) = row.manager.owed_barrier(&row.id).unwrap();
            assert_eq!(command, Some(row.command.clone()));
            let words = match kind {
                "append" => "whose append to the journal did not settle",
                _ => "which the zone serves with no version known",
            };
            assert_eq!(
                reason,
                format!(
                    "zone example-test owes the result of the change of records {}, {words}, so \
                     the zone takes no change of its journal until the recovery of a later build \
                     settles it",
                    row.command
                )
            );
            let held = Some(Head::Unsettled { known });
            assert_eq!(row.manager.head(&row.id), held);
            // The try of the writer finds a ledger that still fails.
            owed::LEDGER_FAILS.with(|fails| fails.set(2));
            let refusal = row
                .manager
                .zones()
                .submit_update(update("u2", add("b", 2)), UnixSeconds::new(300))
                .expect_err("the zone owes a result");
            owed::LEDGER_FAILS.with(|fails| fails.set(0));
            assert!(refusal.to_string().contains("owes the result"), "{refusal}");
            // A second entry is logged, and the first stays with its head.
            row.manager.owe(
                &row.id,
                OwedResult::append(
                    row.sent.key(),
                    row.command.clone(),
                    row.before,
                    AppendStage::Write,
                ),
            );
            // The failed try of the writer warned for the entry, which is the first all the same.
            let Some(crate::command::Owed::Result(kept)) = row.owed() else {
                panic!("owed");
            };
            assert_eq!(
                *kept,
                OwedResult {
                    warned: kept.warned,
                    ..owed
                }
            );
            assert_eq!(row.manager.head(&row.id), held);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod stop_tests {
    use super::fixture::pending_row;
    use super::*;
    use crate::command::journal::updates::ZoneState;
    use crate::command::journal::updates::tests::{add, command as update, other_command};

    /// A stopped zone goes to the query path through its hook stopped, with no records, so it
    /// answers SERVFAIL, the health report names it with its reason, and it takes no update. The
    /// other zone keeps its records, is not named, and takes an update.
    #[test]
    fn a_stop_holds_back_its_zone_alone() {
        let row = pending_row(true);
        row.taken.lock().unwrap().clear();
        {
            let held = row.manager.hold_applying().unwrap();
            held.locked().stop_zone(&row.id, "a reason of the test");
        }
        let other = zone::ZoneId::new("other-test").unwrap();
        let taken = row
            .taken
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("the hook took the zones");
        let of = |id: &zone::ZoneId| taken.iter().find(|zone| zone.id() == id).unwrap().clone();
        let stopped = of(&row.id);
        assert_eq!(stopped.stopped(), Some("a reason of the test"));
        assert_eq!(stopped.records(), 0);
        let served = of(&other);
        assert!(served.stopped().is_none() && served.records() > 0);
        assert_eq!(
            row.state(&row.id),
            Some((ZoneState::Stopped, String::from("a reason of the test")))
        );
        assert!(row.state(&other).is_none());
        assert!(matches!(
            row.manager.head(&row.id),
            Some(Head::Unsettled { known }) if known == row.before.place()
        ));
        row.manager
            .zones()
            .submit_update(other_command("o2", 8), UnixSeconds::new(300))
            .unwrap();
        let refusal = row
            .manager
            .zones()
            .submit_update(update("u2", add("b", 2)), UnixSeconds::new(310))
            .expect_err("the zone is stopped");
        assert!(refusal.to_string().contains("stopped"), "{refusal}");
    }
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[cfg(debug_assertions)]
    use super::super::tests::kept_at;
    use super::super::tests::{stored, submission};
    use super::fixture::{Pending, pending_row};
    use super::*;
    use crate::command::journal::updates::ZoneState;
    use crate::command::journal::updates::tests::{add, command as update};
    use tadoru_core::UnixSeconds;

    impl Pending {
        fn of(&self) -> Settling<'_> {
            self.of_command(&self.command)
        }

        fn of_command<'a>(&'a self, command: &'a CommandId) -> Settling<'a> {
            Settling::new(self.sent.key(), command, &self.id, self.before)
        }

        /// `applied` of the change `served`, with a version.
        fn applied(&self, served: Served) -> Settlement {
            Settlement::Applied {
                served,
                version: state::RecordsVersion::new([5; 16]),
                body: state::AnswerBody::new(
                    format!("{{\"command\":\"{}\"}}", self.command).into_bytes(),
                )
                .unwrap(),
            }
        }

        /// The settlement of an append that the journal refused for `reason`.
        fn refused(&self, reason: &str) -> Settlement {
            append_refused(&self.command, reason).unwrap()
        }

        fn settle(
            &self,
            of: &Settling<'_>,
            fault: Option<Fault>,
            settlement: Settlement,
        ) -> Settled {
            let held = self.manager.hold_applying().unwrap();
            FAULT.with(|cell| cell.set(fault));
            held.locked().settle(of, settlement, 120)
        }

        fn row(&self) -> state::RecordChange {
            self.manager
                .control
                .stored_record_change(&self.sent.key(), UnixSeconds::new(130))
                .unwrap()
                .unwrap()
        }
    }

    /// The stop reason of the command `command` for `what`, as an operator reads it.
    fn stop_reason(command: &CommandId, what: &str) -> String {
        format!(
            "the ledger and this process disagree on the change of records {command}: {what}. The \
             zone answers SERVFAIL and takes no change until the server stops, and the next start \
             reads the zone again"
        )
    }

    /// A settlement that lands is done, with the answer that the row keeps: for `applied`, with
    /// its place and its witness, and the head at the change; for a refused append, the stored
    /// `500` with its fixed detail, and the reason in the problem of the command. A second
    /// settlement of the same finds it there already, and answers the same bytes.
    #[test]
    fn a_settlement_lands_now_and_again() {
        for refused in [false, true] {
            let row = pending_row(false);
            let (settlement, head) = match refused {
                false => {
                    let served = row.land();
                    (row.applied(served), served.head())
                }
                true => (row.refused("the journal refused it"), row.before.head()),
            };
            let first = row.settle(&row.of(), None, settlement.clone());
            assert!(matches!(first, Settled::Done(_)), "{first:?}");
            let first = stored(settled_answer(first, &row.sent, &row.command));
            let again = row.settle(&row.of(), None, settlement.clone());
            assert!(matches!(again, Settled::Done(_)), "{again:?}");
            assert_eq!(
                stored(settled_answer(again, &row.sent, &row.command)),
                first
            );
            assert!(row.owed().is_none());
            assert_eq!(row.manager.head(&row.id), Some(head));
            match refused {
                false => {
                    assert_eq!((first.status, first.etag.is_some()), (200, true));
                    assert_eq!(
                        row.manager.control.places_of(&row.command).unwrap(),
                        [row.before.intended().unwrap()]
                    );
                    assert_eq!(
                        row.manager.control.highest_sequence(row.journal).unwrap(),
                        Some(2)
                    );
                }
                true => {
                    assert_eq!(first.status, 500);
                    let body = String::from_utf8(first.body).unwrap();
                    assert!(
                        body.contains("\"title\":\"The journal took no change\"")
                            && body.contains(
                                "\"detail\":\"the journal refused the change before it wrote \
                                 anything\""
                            ),
                        "{body}"
                    );
                    let command = row.manager.control.get(&row.command).unwrap().unwrap();
                    assert!(
                        command
                            .problem
                            .is_some_and(|problem| problem.contains("the journal refused it")),
                        "the reason is the problem of the command"
                    );
                }
            }
        }
    }

    /// An error that comes after the settlement committed answers the row as the ledger keeps
    /// it, and so does a first settlement that did not reach the ledger where the second does.
    #[test]
    fn a_second_settlement_answers_the_row() {
        for fault in [Fault::AfterCommit, Fault::FirstFails] {
            for refused in [false, true] {
                let row = pending_row(false);
                let settlement = match refused {
                    false => row.applied(row.land()),
                    true => row.refused("the journal refused it"),
                };
                let settled = row.settle(&row.of(), Some(fault), settlement);
                assert!(
                    matches!(settled, Settled::Done(_)),
                    "{fault:?}: {settled:?}"
                );
                let answered = stored(settled_answer(settled, &row.sent, &row.command));
                assert_eq!(answered.status, if refused { 500 } else { 200 });
                assert!(row.owed().is_none(), "{fault:?}");
                assert!(row.state(&row.id).is_none(), "{fault:?}");
            }
        }
    }

    /// A settlement that the ledger does not take twice is owed, and the row stays pending. An
    /// `applied` whose witness lands keeps the head at the change, as step 17 says, and one whose
    /// witness fails too holds the head `Unsettled` at the change. A refused append keeps the head
    /// before it, and writes no witness. Each meets a client update at the barrier.
    #[test]
    fn a_settlement_that_does_not_land_is_owed() {
        for case in ["witnessed", "unwitnessed", "refused"] {
            let row = pending_row(false);
            let witness = row.manager.control.highest_sequence(row.journal).unwrap();
            let (settlement, head, kept) = match case {
                "refused" => (
                    row.refused("the journal refused it"),
                    row.before.head(),
                    witness,
                ),
                "witnessed" => {
                    let served = row.land();
                    (row.applied(served), served.head(), Some(2))
                }
                _ => {
                    let served = row.land();
                    (
                        row.applied(served),
                        Head::Unsettled {
                            known: served.place(),
                        },
                        witness,
                    )
                }
            };
            FAULT_WITNESS.with(|fault| fault.set(case == "unwitnessed"));
            let settled = row.settle(&row.of(), Some(Fault::BothFail), settlement);
            assert!(matches!(settled, Settled::Owed), "{case}: {settled:?}");
            assert_eq!(
                settled_answer(settled, &row.sent, &row.command),
                owed_answer(&row.command)
            );
            assert!(matches!(
                row.row().result(),
                state::RecordResult::Pending { .. }
            ));
            assert_eq!(row.manager.head(&row.id), Some(head), "{case}");
            assert_eq!(
                row.manager.control.highest_sequence(row.journal).unwrap(),
                kept,
                "{case}"
            );
            let (_, reason) = row.manager.owed_barrier(&row.id).unwrap();
            assert!(
                reason.contains("whose settlement the ledger did not take"),
                "{reason}"
            );
            // The try of the writer finds a ledger that still fails.
            owed::LEDGER_FAILS.with(|fails| fails.set(2));
            let refusal = row
                .manager
                .zones()
                .submit_update(update("u2", add("b", 2)), UnixSeconds::new(300))
                .expect_err("the zone owes a result");
            owed::LEDGER_FAILS.with(|fails| fails.set(0));
            assert!(refusal.to_string().contains("owes the result"), "{refusal}");
        }
    }

    /// A row that the ledger settled otherwise, a key with no row of the command, and a place that
    /// another command holds each stop the zone, at the first settlement and at the second: its
    /// head is `Unsettled` at the place of its journal, the health report gives the reason, which
    /// names no command of tadoru, nothing is owed, and the row is as it was. At the second, a row
    /// of the same status and body with another problem of its command disagrees too.
    #[cfg(debug_assertions)]
    #[test]
    fn a_row_that_disagrees_stops_the_zone() {
        for case in [
            "otherwise",
            "gone",
            "held",
            "second-otherwise",
            "second-gone",
            "otherwise-applied",
        ] {
            let row = pending_row(false);
            let other = row.sent.key().command([9; 16]).unwrap();
            let command = match case {
                "gone" | "second-gone" => &other,
                _ => &row.command,
            };
            let (settlement, fault, known) = match case {
                "otherwise" => {
                    let refused = row.refused("first").of_ledger();
                    row.manager
                        .control
                        .settle_record_change(
                            &row.sent.key(),
                            &row.command,
                            UnixSeconds::new(115),
                            |_| refused,
                        )
                        .unwrap();
                    let served = row.land();
                    (row.applied(served), None, served.place())
                }
                "held" => {
                    let served = row.land();
                    let holder = submission("example-test", "kept", None, "op")
                        .key()
                        .command([8; 16])
                        .unwrap();
                    kept_at(&row.manager, &holder, "example-test", (row.journal, 2));
                    (row.applied(served), None, served.place())
                }
                "second-otherwise" => {
                    let kept = row.refused("another reason").of_ledger();
                    row.manager
                        .control
                        .settle_record_change(
                            &row.sent.key(),
                            &row.command,
                            UnixSeconds::new(115),
                            |_| kept,
                        )
                        .unwrap();
                    (
                        row.refused("this reason"),
                        Some(Fault::FirstFails),
                        row.before.place(),
                    )
                }
                "second-gone" => {
                    let served = row.land();
                    (row.applied(served), Some(Fault::FirstFails), served.place())
                }
                "otherwise-applied" => {
                    let served = row.land();
                    let applied = row.applied(served).of_ledger();
                    row.manager
                        .control
                        .settle_record_change(
                            &row.sent.key(),
                            &row.command,
                            UnixSeconds::new(115),
                            |_| applied,
                        )
                        .unwrap();
                    (
                        row.refused("the journal refused it"),
                        None,
                        row.before.place(),
                    )
                }
                _ => {
                    let served = row.land();
                    (row.applied(served), None, served.place())
                }
            };
            let before = row.row();
            let settled = row.settle(&row.of_command(command), fault, settlement);
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            let what = reason
                .strip_prefix(&format!(
                    "the ledger and this process disagree on the change of records {command}: "
                ))
                .and_then(|rest| rest.split_once(". The zone answers"))
                .map(|(what, _)| what.to_owned())
                .expect("the reason of a stop");
            assert_eq!(*reason, stop_reason(command, &what), "{case}");
            let expected = match case {
                "otherwise" | "second-otherwise" => "the ledger holds it settled as failed (500)",
                "otherwise-applied" => "the ledger holds it settled as applied (200)",
                "held" => "",
                _ => "the ledger holds no row of it under its key",
            };
            if !expected.is_empty() {
                assert_eq!(what, expected, "{case}");
            }
            assert!(!reason.contains("tadoru zone"), "{case}: {reason}");
            assert!(matches!(
                settled_answer(settled, &row.sent, command),
                RecordChangeAnswer::Internal {
                    rule: "internal",
                    ..
                }
            ));
            assert_eq!(
                row.manager.head(&row.id),
                Some(Head::Unsettled { known }),
                "{case}"
            );
            let (state, health) = row.state(&row.id).expect("named");
            assert_eq!(state, ZoneState::Stopped, "{case}");
            assert_eq!(health, stop_reason(command, &what), "{case}");
            assert!(row.owed().is_none(), "{case}");
            assert_eq!(row.row(), before, "{case}");
        }
    }

    /// An `applied` must name the change of its row as the zone serves it: a row whose journal
    /// before its append names another place or another revision, a change with another digest,
    /// and a change that no publish served are each refused before the ledger is asked, and the
    /// zone stops. The row stays pending.
    #[test]
    fn an_applied_that_is_not_the_change_of_its_row_is_refused() {
        for case in ["place", "revision", "history", "unpublished"] {
            let row = pending_row(false);
            let stale = row.open().before(row.revision + 1);
            let (served, before) = match case {
                "unpublished" => {
                    let Head::At {
                        history,
                        header_base,
                        ..
                    } = row.before.head()
                    else {
                        panic!("a head at the journal");
                    };
                    let forged = Served::forged(Head::At {
                        place: row.before.intended().unwrap(),
                        history,
                        revision: row.revision,
                        header_base,
                    });
                    (forged, row.before)
                }
                "history" => {
                    let Head::At {
                        place,
                        revision,
                        header_base,
                        ..
                    } = row.land().head()
                    else {
                        panic!("a head at the journal");
                    };
                    let forged = Served::forged(Head::At {
                        place,
                        history: [9; 32],
                        revision,
                        header_base,
                    });
                    (forged, row.before)
                }
                // The journal after the change, whose next place is past the change.
                "place" => {
                    let served = row.land();
                    (served, row.open().before(row.revision))
                }
                // The journal before the change under another revision.
                _ => (row.land(), stale),
            };
            let of = Settling::new(row.sent.key(), &row.command, &row.id, before);
            let settled = row.settle(&of, None, row.applied(served));
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            assert_eq!(
                *reason,
                stop_reason(
                    &row.command,
                    "the change that the zone serves is not the change of its row"
                ),
                "{case}"
            );
            assert!(matches!(
                row.row().result(),
                state::RecordResult::Pending { .. }
            ));
            assert_eq!(
                row.state(&row.id).map(|(state, _)| state),
                Some(ZoneState::Stopped)
            );
        }
    }

    /// An `applied` must name the change of its pending row too: a row that names another place,
    /// or another revision, than the journal before the append is refused before the ledger is
    /// asked, and the zone stops. The row stays as it was.
    #[cfg(debug_assertions)]
    #[test]
    fn an_applied_is_bound_to_its_row() {
        for case in ["place", "revision"] {
            let row = pending_row(false);
            let change = match case {
                "place" => "sequence = sequence + 1",
                _ => "revision = revision + 1",
            };
            row.manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER record_change_settles_once;
                     DROP TRIGGER record_change_pending_stays;
                     DROP TRIGGER record_change_place_on_update;
                     UPDATE record_changes SET {change} WHERE command = '{}';",
                    row.command
                ))
                .unwrap();
            let before = row.row();
            let served = row.land();
            let settled = row.settle(&row.of(), None, row.applied(served));
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            assert_eq!(
                *reason,
                stop_reason(
                    &row.command,
                    "the row of the change names another place or another revision"
                ),
                "{case}"
            );
            assert_eq!(row.row(), before, "{case}");
            assert_eq!(
                row.state(&row.id).map(|(state, _)| state),
                Some(ZoneState::Stopped)
            );
        }
    }

    /// The stored answer of a refused append names no file: its detail is the fixed sentence, and
    /// the reason, path and all, is the problem of the command alone.
    #[test]
    fn a_refused_append_answers_with_no_path() {
        let row = pending_row(false);
        let reason = "/var/lib/tadoru/zones/example-test/updates.jnl: the journal takes no append";
        let Settlement::Refused { problem, body, .. } = row.refused(reason) else {
            panic!("a refusal");
        };
        let body: serde_json::Value = serde_json::from_slice(body.as_bytes()).unwrap();
        assert_eq!(
            body["detail"],
            "the journal refused the change before it wrote anything"
        );
        let text = body.to_string();
        assert!(
            !text.split(['"', ' ']).any(|word| word.starts_with('/')
                && word.len() > 1
                && !word.starts_with("/problems/")),
            "{text}"
        );
        assert_eq!(problem, reason);
    }
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod landing {
    use super::super::tests::{landed, stored, submission};
    use super::super::{RECORD_LIMITS, RecordChangeOutcome};
    use super::*;
    use crate::command::journal::updates::AppendStage;
    use crate::command::journal::updates::tests::{
        add, add_room_zone, command as update, restarted, serving,
    };

    fn answer(manager: &ConfigManager, sent: &RecordSubmission, now: i64) -> RecordChangeAnswer {
        match manager.zones().submit_record_change(
            sent,
            &|| UnixSeconds::new(now),
            &|| true,
            &|| UnixSeconds::new(now),
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        }
    }

    fn id() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    fn serves(live: &settings::live::Live, owner: &str) -> bool {
        let name = dns_proto::Name::from_text(owner).unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    /// The command of the row of `sent`.
    fn command_of(manager: &ConfigManager, sent: &RecordSubmission) -> CommandId {
        manager
            .control
            .stored_record_change(&sent.key(), UnixSeconds::new(1_000))
            .unwrap()
            .unwrap()
            .command()
            .clone()
    }

    /// The next writers of the zone meet the barrier where their try finds a ledger that still
    /// fails: a client update and another change of records, each with no row.
    fn barred(manager: &ConfigManager, command: &CommandId) {
        super::owed::LEDGER_FAILS.with(|fails| fails.set(2));
        let refused = manager
            .zones()
            .submit_update(update("u9", add("z", 9)), UnixSeconds::new(900))
            .expect_err("the zone owes a result");
        assert!(refused.to_string().contains("owes the result"), "{refused}");
        let u9 = CommandId::new("u9").unwrap();
        assert!(manager.control.get(&u9).unwrap().is_none(), "no row");
        super::owed::LEDGER_FAILS.with(|fails| fails.set(2));
        let next = answer(manager, &submission("example-test", "k9", None, "op"), 900);
        super::owed::LEDGER_FAILS.with(|fails| fails.set(0));
        assert!(
            matches!(&next, RecordChangeAnswer::Again {
                status: 503,
                rule: Some("unsettled"),
                command: Some(held),
                ..
            } if held == command),
            "{next:?}"
        );
    }

    /// A change that lands on a zone with no journal makes the journal, appends its frame at the
    /// place of its row, serves it, and settles `applied`: `200` with the version of the records
    /// after it as its entity tag, its serial and its outcomes. Its place is witnessed, its command
    /// is activated, the head is at the journal, and a repeat gets the same bytes. A start serves
    /// the change from the journal, with the same version.
    #[test]
    fn a_change_lands() {
        let (dir, manager, live) = serving();
        assert!(!crate::command::journal::updates::tests::journal(&dir).exists());
        let sent = submission("example-test", "k1", None, "op");
        let first = answer(&manager, &sent, 100);
        assert!(landed(&first), "{first:?}");
        let first = stored(first);
        let version = manager
            .zones()
            .zone_view()
            .unwrap()
            .records_version(&id())
            .unwrap();
        assert_eq!(first.etag, Some(format!("\"{version}\"")));
        let body: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
        assert_eq!(body["version"], version.as_str());
        assert_eq!(body["serial"], 2);
        assert_eq!(body["outcomes"]["add"], serde_json::json!(["applied"]));
        assert!(serves(&live, "h0.example.test."));
        let snapshot = live.snapshot();
        let served = snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &id())
            .unwrap();
        assert_eq!(served.soa().serial, 2);
        let command = command_of(&manager, &sent);
        let row = manager.control.get(&command).unwrap().unwrap();
        assert_eq!(row.state, tadoru_core::CommandState::Activated);
        let places = manager.control.places_of(&command).unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].sequence, 1);
        assert!(matches!(
            manager.head(&id()),
            Some(Head::At { place, .. }) if place == places[0]
        ));
        assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");
        drop(manager);
        let (manager, live, _) = restarted(&dir);
        assert!(serves(&live, "h0.example.test."));
        assert_eq!(
            manager.zones().zone_view().unwrap().records_version(&id()),
            Some(version)
        );
    }

    /// An append whose write or sync fails owes its result: `503` `unsettled` with the command,
    /// the row pending, the stage kept, and the head `Unsettled` at the journal before the append.
    /// The next writers meet the barrier.
    #[cfg(debug_assertions)]
    #[test]
    fn an_append_that_fails_owes_its_result() {
        for (hook, stage) in [
            (&zone_store::journal::FAIL_NEXT_APPEND, AppendStage::Write),
            (&zone_store::journal::FAIL_NEXT_SYNC, AppendStage::Sync),
        ] {
            let (_dir, manager, _live) = serving();
            manager
                .zones()
                .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
                .unwrap();
            let Some(Head::At { place: before, .. }) = manager.head(&id()) else {
                panic!("a head at the journal");
            };
            let sent = submission("example-test", "k1", None, "op");
            hook.with(|fail| fail.set(true));
            let answered = answer(&manager, &sent, 200);
            let command = command_of(&manager, &sent);
            assert_eq!(answered, owed_answer(&command), "{stage:?}");
            assert!(matches!(
                manager
                    .control
                    .stored_record_change(&sent.key(), UnixSeconds::new(210))
                    .unwrap()
                    .unwrap()
                    .result(),
                state::RecordResult::Pending { .. }
            ));
            let owed = manager.owed.lock().unwrap().get(&Some(id())).cloned();
            assert!(
                matches!(&owed, Some(crate::command::Owed::Result(result))
                    if matches!(result.kind, OwedKind::Append { before: was, stage: kept }
                        if kept == stage && was.place() == before)),
                "{owed:?}"
            );
            assert_eq!(manager.head(&id()), Some(Head::Unsettled { known: before }));
            barred(&manager, &command);
        }
    }

    /// An append that the journal refuses after the row settles `failed`, with the stored `500`
    /// `append-refused`, which a repeat gets again. Nothing is written to the journal, nothing is
    /// owed, and the next update goes on.
    #[test]
    fn an_unexpected_refusal_is_stored() {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
            .unwrap();
        let bytes = std::fs::read(crate::command::journal::updates::tests::journal(&dir)).unwrap();
        let head = manager.head(&id());
        let sent = submission("example-test", "k1", None, "op");
        APPEND_ASTRAY.with(|astray| astray.set(true));
        let refused = stored(answer(&manager, &sent, 200));
        assert_eq!(refused.status, 500);
        let body = String::from_utf8(refused.body.clone()).unwrap();
        assert!(
            body.contains("\"rule\":\"append-refused\"") && body.contains(APPEND_REFUSED),
            "{body}"
        );
        assert_eq!(stored(answer(&manager, &sent, 210)), refused, "a repeat");
        let command = command_of(&manager, &sent);
        let row = manager.control.get(&command).unwrap().unwrap();
        assert_eq!(row.state, tadoru_core::CommandState::Failed);
        assert_eq!(
            std::fs::read(crate::command::journal::updates::tests::journal(&dir)).unwrap(),
            bytes
        );
        assert_eq!(manager.head(&id()), head);
        assert!(manager.owed_barrier(&id()).is_none());
        manager
            .zones()
            .submit_update(update("u2", add("b", 2)), UnixSeconds::new(300))
            .unwrap();
    }

    /// A change that landed and is served, whose settlement the ledger does not take, owes it:
    /// `503` `unsettled`, the row pending, the place witnessed, and the head at the journal. A
    /// change whose version is not known owes its result too, with the head `Unsettled` at its
    /// place. Each is served, and the next writers meet the barrier.
    #[test]
    fn a_landed_change_that_does_not_settle_owes_its_result() {
        for case in ["settlement", "version"] {
            let (_dir, manager, live) = serving();
            let sent = submission("example-test", "k1", None, "op");
            match case {
                "settlement" => FAULT.with(|fault| fault.set(Some(Fault::BothFail))),
                _ => NO_VERSION.with(|none| none.set(true)),
            }
            let answered = answer(&manager, &sent, 200);
            let command = command_of(&manager, &sent);
            assert_eq!(answered, owed_answer(&command), "{case}");
            assert!(serves(&live, "h0.example.test."), "{case}");
            assert!(matches!(
                manager
                    .control
                    .stored_record_change(&sent.key(), UnixSeconds::new(210))
                    .unwrap()
                    .unwrap()
                    .result(),
                state::RecordResult::Pending { .. }
            ));
            let owed = manager.owed.lock().unwrap().get(&Some(id())).cloned();
            let Some(crate::command::Owed::Result(result)) = owed else {
                panic!("{case}: {owed:?}");
            };
            match (case, &result.kind) {
                (
                    "settlement",
                    OwedKind::Applied {
                        served,
                        witnessed: true,
                        ..
                    },
                ) => {
                    assert_eq!(served.place().sequence, 1, "the place of the change");
                    assert_eq!(manager.head(&id()), Some(served.head()));
                    assert_eq!(served.revision(), live.snapshot().revision);
                    assert_eq!(
                        manager
                            .control
                            .highest_sequence(served.place().journal)
                            .unwrap(),
                        Some(1)
                    );
                }
                ("version", OwedKind::Landed { served }) => {
                    assert_eq!(served.place().sequence, 1, "the place of the change");
                    assert_eq!(
                        manager.head(&id()),
                        Some(Head::Unsettled {
                            known: served.place()
                        })
                    );
                }
                (case, kind) => panic!("{case}: {kind:?}"),
            }
            barred(&manager, &command);
        }
    }

    /// The version of a change that lands is read from a view that is not stored: a reader under the
    /// lock, between the version and the settlement, still sees the version before the change. A
    /// settlement that does not land, with no witness, then leaves the zone with no version.
    #[test]
    fn the_version_of_a_landing_is_not_seen_before_its_end() {
        let (_dir, manager, _live) = serving();
        let before = manager.zones().zone_view().unwrap().records_version(&id());
        assert!(before.is_some());
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        let kept = std::rc::Rc::clone(&seen);
        AFTER_VERSION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                kept.replace(Some(
                    manager
                        .zones()
                        .zone_view()
                        .and_then(|view| view.records_version(&id())),
                ));
            }));
        });
        FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
        FAULT_WITNESS.with(|fault| fault.set(true));
        let sent = submission("example-test", "k1", None, "op");
        let answered = answer(&manager, &sent, 200);
        assert_eq!(answered, owed_answer(&command_of(&manager, &sent)));
        assert_eq!(seen.borrow_mut().take(), Some(before), "the version before");
        assert_eq!(
            manager.zones().zone_view().unwrap().records_version(&id()),
            None
        );
    }

    /// A pending row under the key of another request, which another writer started, holds the
    /// zone of that row wherever this process meets it: at the repeat lookup, at the admission and
    /// at the start. The answer is `key-reused`, and then a client update, a freeze, a checkpoint by
    /// hand and another change of the zone meet the barrier, while another zone goes on.
    #[test]
    fn a_pending_row_of_another_request_holds_its_zone() {
        for at in ["lookup", "admission", "start"] {
            let (dir, manager, _live) = serving();
            add_room_zone(&manager);
            manager
                .zones()
                .submit_update(update("u0", add("z", 9)), UnixSeconds::new(100))
                .unwrap();
            let journal_path = crate::command::journal::updates::tests::journal(&dir);
            let second = state::ControlStore::open(&dir.path().join("state")).unwrap();
            let started = std::rc::Rc::new(std::cell::RefCell::new(None));
            let kept = std::rc::Rc::clone(&started);
            let hooked_path = journal_path.clone();
            let other_writer = move |manager: &ConfigManager| {
                let row = super::super::tests::start_on(
                    &second,
                    manager,
                    &super::super::tests::submission_of(
                        "example-test",
                        "k1",
                        None,
                        "op",
                        super::super::tests::adds(2),
                    ),
                    (150, &RECORD_LIMITS),
                    |_| {
                        super::super::tests::pending_at(super::super::tests::made_journal(
                            &hooked_path,
                        ))
                    },
                );
                kept.replace(Some(row));
            };
            match at {
                "lookup" => other_writer(&manager),
                "admission" => super::super::BEFORE_ADMISSION
                    .with(|hook| *hook.borrow_mut() = Some(Box::new(other_writer))),
                _ => BEFORE_START.with(|hook| *hook.borrow_mut() = Some(Box::new(other_writer))),
            }
            let sent = submission("example-test", "k1", None, "op");
            let answered = answer(&manager, &sent, 200);
            let Some(state::RecordStarted::New(command)) = started.borrow_mut().take() else {
                panic!("{at}: the other writer started no row");
            };
            assert!(
                matches!(&answered, RecordChangeAnswer::KeyReused { command: held, .. }
                    if *held == command),
                "{at}: {answered:?}"
            );
            assert!(
                matches!(
                    manager.owed.lock().unwrap().get(&Some(id())),
                    Some(crate::command::Owed::Started { command: held, .. }) if *held == command
                ),
                "{at}"
            );
            barred(&manager, &command);
            let freeze = manager
                .zones()
                .freeze(
                    &id(),
                    CommandId::new("freeze-1").unwrap(),
                    crate::command::tests::by_hand(),
                    UnixSeconds::new(400),
                )
                .expect_err("the zone owes a result");
            assert!(
                freeze.to_string().contains("owes the result"),
                "{at}: {freeze}"
            );
            let checkpoint = manager
                .zones()
                .checkpoint(
                    &id(),
                    crate::command::tests::by_hand(),
                    UnixSeconds::new(410),
                )
                .expect_err("the zone owes a result");
            assert!(
                checkpoint.to_string().contains("owes the result"),
                "{at}: {checkpoint}"
            );
            manager
                .zones()
                .submit_update(
                    crate::command::journal::updates::tests::other_command("o1", 7),
                    UnixSeconds::new(420),
                )
                .unwrap();
        }
    }

    /// A start that refuses after the journal is made leaves that journal, empty: a valid state
    /// that serves nothing new. A pending row of the same request that another writer started
    /// between the admission and the start holds the zone as owing its result; a quota that
    /// another writer filled answers `429`. Neither makes a row of this request, and the next
    /// change appends to the journal.
    #[cfg(debug_assertions)]
    #[test]
    fn a_start_refused_after_the_journal_leaves_it_empty() {
        for case in ["pending", "quota"] {
            let (dir, manager, live) = serving();
            let journal_path = crate::command::journal::updates::tests::journal(&dir);
            let sent = submission("example-test", "k1", None, "op");
            let second = state::ControlStore::open(&dir.path().join("state")).unwrap();
            let started = std::rc::Rc::new(std::cell::RefCell::new(None));
            let kept = std::rc::Rc::clone(&started);
            BEFORE_START.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                    let row = match case {
                        "pending" => Some(super::super::tests::start_on(
                            &second,
                            manager,
                            &submission("example-test", "k1", None, "op"),
                            (150, &RECORD_LIMITS),
                            |_| {
                                super::super::tests::pending_at(super::super::tests::made_journal(
                                    &journal_path,
                                ))
                            },
                        )),
                        _ => {
                            // A journal row of the caller, settled `failed`, in the window.
                            let state::RecordStarted::New(other) = super::super::tests::start_on(
                                &second,
                                manager,
                                &submission("example-test", "p", None, "op"),
                                (150, &RECORD_LIMITS),
                                |_| super::super::tests::pending(),
                            ) else {
                                panic!("a new row");
                            };
                            second
                                .lock_for_tests()
                                .execute_batch(&format!(
                                    "UPDATE record_changes SET result = 'failed', outcomes = NULL, \
                                     serial = NULL, status = 500, body = CAST('{{}}' AS BLOB), \
                                     settled_at = 150 WHERE command = '{other}';
                                     UPDATE commands SET state = 'failed', problem = 'failed' \
                                     WHERE id = '{other}';"
                                ))
                                .unwrap();
                            None
                        }
                    };
                    kept.replace(row);
                }));
            });
            let limits = state::RecordLimits {
                caller_journal: std::num::NonZeroU64::MIN,
                ..RECORD_LIMITS
            };
            let answered = match manager.submit_record_change_within(
                &sent,
                (&|| 200, &|| 200),
                &|| true,
                if case == "quota" {
                    &limits
                } else {
                    &RECORD_LIMITS
                },
            ) {
                RecordChangeOutcome::Answered(answer) => answer,
                RecordChangeOutcome::Abandoned => panic!("abandoned"),
            };
            let path = crate::command::journal::updates::tests::journal(&dir);
            let bytes = std::fs::read(&path).expect("the journal is made");
            let reading = zone::journal::read(&bytes).unwrap();
            assert!(reading.transactions.is_empty(), "{case}: an empty journal");
            assert!(!serves(&live, "h0.example.test."), "{case}");
            match case {
                "pending" => {
                    let Some(state::RecordStarted::New(command)) = started.borrow_mut().take()
                    else {
                        panic!("the other writer started no row");
                    };
                    assert!(
                        matches!(&answered, RecordChangeAnswer::Again {
                            status: 503,
                            rule: Some("unsettled"),
                            command: Some(held),
                            ..
                        } if *held == command),
                        "{answered:?}"
                    );
                    assert!(matches!(
                        manager.owed.lock().unwrap().get(&Some(id())),
                        Some(crate::command::Owed::Started { command: held, .. }) if *held == command
                    ));
                    barred(&manager, &command);
                }
                _ => {
                    assert!(
                        matches!(&answered, RecordChangeAnswer::Again { status: 429, .. }),
                        "{answered:?}"
                    );
                    assert!(
                        manager
                            .control
                            .stored_record_change(&sent.key(), UnixSeconds::new(210))
                            .unwrap()
                            .is_none()
                    );
                    assert!(manager.owed_barrier(&id()).is_none());
                    // The next change appends to the empty journal.
                    let next = answer(&manager, &submission("example-test", "k2", None, "op"), 300);
                    assert!(landed(&next), "{next:?}");
                }
            }
        }
    }

    /// A change lands under each scheme of the serial, and a start serves the same serial: the
    /// serial of the answer, the SOA served, the serials of the frame, the repeat, the version and
    /// the serial after the start all agree.
    #[test]
    fn a_change_lands_under_each_scheme_of_the_serial() {
        // 2027-01-15 in UTC.
        let clock = 1_800_000_000;
        for (extra, serial) in [
            ("", 2),
            ("serial = \"unixtime\"\n", 1_800_000_000),
            ("serial = \"date\"\n", 2_027_011_500),
        ] {
            let (dir, manager, live) = serving();
            if !extra.is_empty() {
                crate::command::journal::updates::tests::generation(
                    &manager,
                    "scheme",
                    super::super::tests::meta(extra),
                    100,
                );
            }
            let sent = submission("example-test", "k1", None, "op");
            let first = match manager.zones().submit_record_change(
                &sent,
                &|| UnixSeconds::new(200),
                &|| true,
                &|| UnixSeconds::new(clock),
            ) {
                RecordChangeOutcome::Answered(answer) => answer,
                RecordChangeOutcome::Abandoned => panic!("abandoned"),
            };
            assert!(landed(&first), "{extra}: {first:?}");
            let first = stored(first);
            let body: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
            assert_eq!(body["serial"], serial, "{extra}");
            let served = |live: &settings::live::Live| {
                let snapshot = live.snapshot();
                snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.id() == &id())
                    .unwrap()
                    .soa()
                    .serial
            };
            assert_eq!(served(&live), serial, "{extra}");
            let bytes =
                std::fs::read(crate::command::journal::updates::tests::journal(&dir)).unwrap();
            let reading = zone::journal::read(&bytes).unwrap();
            let (frame, _) = reading.transactions.last().unwrap();
            assert_eq!(
                (frame.serial_before, frame.serial_after),
                (Serial::new(1), Serial::new(serial)),
                "{extra}"
            );
            assert_eq!(
                stored(answer(&manager, &sent, 210)),
                first,
                "{extra}: a repeat"
            );
            let version = manager.zones().zone_view().unwrap().records_version(&id());
            assert_eq!(
                first.etag,
                version.as_ref().map(|version| format!("\"{version}\""))
            );
            drop(manager);
            let (manager, live, _) = restarted(&dir);
            assert_eq!(served(&live), serial, "{extra}: after a start");
            assert_eq!(
                manager.zones().zone_view().unwrap().records_version(&id()),
                version
            );
        }
    }

    /// The record `h0.example.test. IN A 192.0.2.9` that `adds(1)` adds, in the list `list`.
    fn h0_in(list: zone::EditList) -> zone::Lists {
        let text = "h0.example.test. IN A 192.0.2.9";
        let item = || {
            zone::Item::new(
                dns_proto::Name::from_text("h0.example.test.").unwrap(),
                dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
            )
        };
        let sent = |item| zone::Sent {
            item,
            text: text.to_owned(),
        };
        match list {
            zone::EditList::Add => super::super::tests::adds(1),
            zone::EditList::TurnOff => zone::Lists {
                turn_off: vec![sent(item())],
                ..zone::Lists::default()
            },
            zone::EditList::Remove => zone::Lists {
                remove: vec![sent(item())],
                ..zone::Lists::default()
            },
            zone::EditList::TurnOn => zone::Lists {
                turn_on: vec![sent(item())],
                ..zone::Lists::default()
            },
            zone::EditList::SetTtl | zone::EditList::Replace | zone::EditList::Notes => {
                panic!("no line of set_ttl, replace or notes here")
            }
        }
    }

    /// A record added, turned off, turned on, turned off again and removed moves the serial by the scheme at each
    /// change, as the add does: the serial of the answer, the SOA served, the serials of the frame
    /// and the serial after a start agree. `date` moves to the next number of the day for a second
    /// change on the day, and to the new day for one on the next; `unixtime` moves past a serial
    /// that the clock does not pass (`SerialScheme::next`).
    #[test]
    fn a_turning_off_and_on_lands_under_each_scheme_of_the_serial() {
        // 2027-01-15 in UTC, and the same hour the next day.
        let day = 1_800_000_000;
        let next_day = day + 86_400;
        // For each scheme: the line, then for each change the clock and the serial it gives.
        type Step = (zone::EditList, i64, u32);
        let schemes: [(&str, [Step; 5]); 3] = [
            (
                "",
                [
                    (zone::EditList::Add, day, 2),
                    (zone::EditList::TurnOff, day, 3),
                    (zone::EditList::TurnOn, next_day, 4),
                    (zone::EditList::TurnOff, next_day, 5),
                    // A remove of the record that is turned off, at the clock of the serial.
                    (zone::EditList::Remove, next_day, 6),
                ],
            ),
            (
                "serial = \"unixtime\"\n",
                [
                    (zone::EditList::Add, day, 1_800_000_000),
                    (zone::EditList::TurnOff, day + 3, 1_800_000_003),
                    (zone::EditList::TurnOn, day + 10, 1_800_000_010),
                    // The clock stands where the serial is, so the serial moves past it.
                    (zone::EditList::TurnOff, day + 10, 1_800_000_011),
                    (zone::EditList::Remove, day + 20, 1_800_000_020),
                ],
            ),
            (
                "serial = \"date\"\n",
                [
                    (zone::EditList::Add, day, 2_027_011_500),
                    (zone::EditList::TurnOff, next_day, 2_027_011_600),
                    (zone::EditList::TurnOn, 2 * 86_400 + day, 2_027_011_700),
                    // A second change on the day takes the next number of the day.
                    (zone::EditList::TurnOff, 2 * 86_400 + day, 2_027_011_701),
                    (zone::EditList::Remove, 3 * 86_400 + day, 2_027_011_800),
                ],
            ),
        ];
        for (extra, steps) in schemes {
            let (dir, manager, live) = serving();
            if !extra.is_empty() {
                crate::command::journal::updates::tests::generation(
                    &manager,
                    "scheme",
                    super::super::tests::meta(extra),
                    100,
                );
            }
            let served = |live: &settings::live::Live| {
                let snapshot = live.snapshot();
                snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.id() == &id())
                    .unwrap()
                    .soa()
                    .serial
            };
            let held_off = |live: &settings::live::Live| {
                let snapshot = live.snapshot();
                let name = dns_proto::Name::from_text("h0.example.test.").unwrap();
                snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.id() == &id())
                    .unwrap()
                    .turned_off()
                    .iter()
                    .any(|record| record.name == name)
            };
            let mut before = 1;
            let mut last = zone::EditList::Add;
            for (at, (list, clock, serial)) in steps.into_iter().enumerate() {
                let key = format!("k{at}");
                let sent = super::super::tests::submission_of(
                    "example-test",
                    &key,
                    None,
                    "op",
                    h0_in(list),
                );
                let first = match manager.zones().submit_record_change(
                    &sent,
                    &|| UnixSeconds::new(200),
                    &|| true,
                    &|| UnixSeconds::new(clock),
                ) {
                    RecordChangeOutcome::Answered(answer) => answer,
                    RecordChangeOutcome::Abandoned => panic!("abandoned"),
                };
                assert!(landed(&first), "{extra} {list:?}: {first:?}");
                let first = stored(first);
                let body: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
                assert_eq!(body["serial"], serial, "{extra} {list:?}");
                assert_eq!(served(&live), serial, "{extra} {list:?}");
                assert_eq!(
                    serves(&live, "h0.example.test."),
                    matches!(list, zone::EditList::Add | zone::EditList::TurnOn),
                    "{extra} {list:?}: served"
                );
                assert_eq!(
                    held_off(&live),
                    list == zone::EditList::TurnOff,
                    "{extra} {list:?}: held off"
                );
                let bytes =
                    std::fs::read(crate::command::journal::updates::tests::journal(&dir)).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let (frame, _) = reading.transactions.last().unwrap();
                assert_eq!(
                    (frame.serial_before, frame.serial_after),
                    (Serial::new(before), Serial::new(serial)),
                    "{extra} {list:?}"
                );
                assert_eq!(
                    stored(answer(&manager, &sent, 210)),
                    first,
                    "{extra} {list:?}: a repeat"
                );
                before = serial;
                last = list;
            }
            let version = manager.zones().zone_view().unwrap().records_version(&id());
            drop(manager);
            let (manager, live, _) = restarted(&dir);
            assert_eq!(served(&live), before, "{extra}: after a start");
            assert_eq!(
                serves(&live, "h0.example.test."),
                matches!(last, zone::EditList::Add | zone::EditList::TurnOn),
                "{extra}: served after a start"
            );
            assert_eq!(
                held_off(&live),
                last == zone::EditList::TurnOff,
                "{extra}: held off after a start"
            );
            assert!(version.is_some(), "{extra}");
            assert_eq!(
                manager.zones().zone_view().unwrap().records_version(&id()),
                version
            );
        }
    }

    /// A zone with no update policy is noted quiet at the place of a change that lands, so the tick
    /// checkpoints it once it is quiet; a zone with a policy is not.
    #[test]
    fn a_change_notes_a_zone_with_no_policy_quiet() {
        for policy in [true, false] {
            let (_dir, manager, _live) = serving();
            if !policy {
                crate::command::journal::updates::tests::generation(
                    &manager,
                    "no-policy",
                    crate::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                        content: String::from("name = \"example.test\"\nkind = \"primary\"\n"),
                    },
                    100,
                );
            }
            manager.checkpoints.lock().unwrap().due.clear();
            let sent = submission("example-test", "k1", None, "op");
            assert!(landed(&answer(&manager, &sent, 200)));
            let place = manager
                .control
                .places_of(&command_of(&manager, &sent))
                .unwrap()[0];
            let due = manager
                .checkpoints
                .lock()
                .unwrap()
                .due
                .get(&id())
                .map(|due| (due.place, due.why));
            match policy {
                true => assert!(
                    !matches!(
                        due,
                        Some((_, crate::command::zone_files::checkpoint::Why::Quiet))
                    ),
                    "{due:?}"
                ),
                false => assert_eq!(
                    due,
                    Some((place, crate::command::zone_files::checkpoint::Why::Quiet))
                ),
            }
        }
    }

    /// An append that the journal refuses after the row, whose settlement the ledger does not take
    /// twice, owes the refused result: the row pending, the head as it was, the barrier for the
    /// next writers. A start then finds no frame of the change at its place, and settles the row
    /// `failed` with `not-in-journal`, so the zone takes changes again.
    #[test]
    fn a_refusal_that_does_not_settle_owes_its_result() {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
            .unwrap();
        let head = manager.head(&id());
        let sent = submission("example-test", "k1", None, "op");
        APPEND_ASTRAY.with(|astray| astray.set(true));
        FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
        let answered = answer(&manager, &sent, 200);
        let command = command_of(&manager, &sent);
        assert_eq!(answered, owed_answer(&command));
        assert!(matches!(
            manager
                .control
                .stored_record_change(&sent.key(), UnixSeconds::new(210))
                .unwrap()
                .unwrap()
                .result(),
            state::RecordResult::Pending { .. }
        ));
        let owed = manager.owed.lock().unwrap().get(&Some(id())).cloned();
        assert!(
            matches!(&owed, Some(crate::command::Owed::Result(result))
                if matches!(&result.kind, OwedKind::Refused { problem, .. }
                    if problem.contains("another place than the one that the change names"))),
            "{owed:?}"
        );
        assert_eq!(manager.head(&id()), head);
        barred(&manager, &command);
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        assert!(manager.owed.lock().unwrap().is_empty());
        let row = manager
            .control
            .record_change_of(&sent.key())
            .unwrap()
            .unwrap();
        assert!(
            matches!(row.result(), state::RecordResult::Settled { body, .. }
                if String::from_utf8_lossy(body.as_bytes()).contains("not-in-journal")),
            "{:?}",
            row.result()
        );
        manager
            .zones()
            .submit_update(update("u2", add("b", 2)), UnixSeconds::new(300))
            .unwrap();
    }
}
