//! The try of an owed result of a change of records (ADR-095 Decision 6, tasks 7a1a to 7a2b of
//! `07-zone-types.md`): a settlement that this process decided and the ledger did not take is
//! written again, where the zone owes it, before a writer of its journal goes on. Each writer
//! calls it from task 7a3 on.

use tadoru_core::{CommandId, CommandState};

use super::super::super::Owed;
use super::super::ConfigManager;
use super::{Head, OwedKind, OwedResult, stop_reason};

/// What a try of the owed result of a zone came to. A writer of the zone's journal goes on only
/// for [`Tried::Clear`] and [`Tried::Settled`], and answers its refusal for the rest before any
/// read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Tried {
    /// The zone owes no result.
    Clear,
    /// The try settled the result that the zone owed.
    Settled,
    /// The result is still owed: the ledger did not take it, or the version of a change served
    /// with no version known is not known in the revision that runs.
    Owed { command: CommandId, reason: String },
    /// The ledger and this process disagree, so the zone is stopped.
    Stopped { reason: String },
    /// A result that this try does not decide: a row that a start left, a command that the start
    /// could not tell, the hold of every zone, or an append that did not settle (task 7b). The
    /// command is not known where the row of the key does not read.
    Held {
        command: Option<CommandId>,
        reason: String,
    },
}

impl Tried {
    /// Whether the writer goes on.
    #[cfg(test)]
    pub(in crate::command) fn goes_on(&self) -> bool {
        matches!(self, Tried::Clear | Tried::Settled)
    }
}

/// What a writer of a journal does after the try at its lock ([`ConfigManager::tried_barrier`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Barrier {
    /// The zone owes nothing now, or the try settled what it owed: the writer goes on.
    Open,
    /// The zone still owes a result: the writer refuses, with the command in the way where it is
    /// known, and keeps the refusal under no key.
    Owed {
        command: Option<CommandId>,
        reason: String,
    },
    /// The try stopped the zone, as the ledger disagrees: the writer answers as it answers for a
    /// stopped zone, with the reason of the stop.
    Stopped { reason: String },
}

/// A step of a try after which a test makes the process crash.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TryStep {
    /// The ledger took the settlement.
    Ledger,
    /// The head is put back.
    Head,
    /// The zone is stopped, for a ledger that disagrees.
    Stop,
}

#[cfg(test)]
thread_local! {
    /// Set by a test to end the next try right after a step, as a crash leaves it.
    pub(super) static CRASH_AFTER: std::cell::Cell<Option<TryStep>> =
        const { std::cell::Cell::new(None) };
    /// Set by a test so that the step of [`CRASH_AFTER`] unwinds, and nothing after it runs, as
    /// a crash of the process there leaves it.
    pub(super) static CRASH_UNWINDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// How many times a try of this thread called the ledger to settle.
    pub(super) static LEDGER_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many of the next calls of a try of this thread to the ledger fail.
    pub(in crate::command) static LEDGER_FAILS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many of the next reads of the places of a command, by a try of this thread, fail.
    pub(super) static PLACES_FAILS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many warnings that a result stays owed the tries of this thread logged.
    pub(super) static WARNINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The reason of the last of those warnings.
    pub(super) static LAST_WARNING: std::cell::Cell<Option<Owing>> =
        const { std::cell::Cell::new(None) };
    /// Whether the last try of this thread ran with the lock of the applier held.
    pub(super) static TRIED_UNDER_LOCK: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
    /// What a test runs once in a try of a change with no version known, after its first read of
    /// the row and before the settlement.
    pub(super) static AFTER_ROW_READ: std::cell::RefCell<Option<super::super::BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
    /// What a test runs once in a try of a change with no version known, after the version and
    /// before the ledger.
    pub(super) static AFTER_TRY_VERSION: std::cell::RefCell<Option<super::super::BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn crashes_after(step: TryStep) -> bool {
    CRASH_AFTER.with(|crash| {
        let now = crash.get() == Some(step);
        if now {
            crash.set(None);
            if CRASH_UNWINDS.with(std::cell::Cell::get) {
                panic!("a test crashes the try after {step:?}");
            }
        }
        now
    })
}

/// What a try found in the ledger.
enum Found {
    /// The ledger holds the settlement, now or from before, or the audit of ADR-161 took it.
    Done,
    /// The ledger holds something else, as the reason says.
    Disagrees(String),
    /// The ledger did not answer twice.
    Unsure,
}

impl ConfigManager {
    /// Try the result that zone `id` owes, under the lock of the applier, right after the lock and
    /// before any read of the zone (ADR-095 Decision 6). A settlement that this process decided
    /// is written again: `clock` gives its time, sampled once and only here. Where the ledger
    /// takes it, the head goes back to the change where it is still the head that the failure
    /// left under the revision that runs, and the entry goes last. Where the ledger disagrees, the
    /// zone stops first, and then the entry goes. A row that a start left and an append that did
    /// not settle are not tried here, and neither is the zone's own result while an entry holds
    /// every zone: that entry holds its head too.
    ///
    /// A change served with no version known gets its version first, from the files of the
    /// revision of its row and at the head that the try would put back, with no head set (task
    /// 7a2b). Where the revision that runs is another, or the zone is stopped, the version is not
    /// known, and the result stays owed with no call of the ledger and no read of the clock. The
    /// row of the key is then read and compared, the clock is read, and the settlement `applied`
    /// is built from the outcomes of the row that the ledger holds.
    ///
    /// A result of a zone that no longer holds the journal of the result, because a generation
    /// deleted the zone, made it again, or serves it at its files, settles the ledger alone (task
    /// 7a2a): no head goes back, no zone stops, and the entry goes, so it holds no zone made
    /// again. A disagreement of such a result is logged.
    pub(in crate::command) fn try_owed(&self, id: &zone::ZoneId, clock: &dyn Fn() -> i64) -> Tried {
        #[cfg(test)]
        TRIED_UNDER_LOCK.with(|under| under.set(Some(self.applying.try_lock().is_err())));
        let entry = {
            let owed = self
                .owed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match (owed.get(&None), owed.get(&Some(id.clone()))) {
                (Some(every), _) => Some((false, every.clone())),
                (None, Some(entry)) => Some((true, entry.clone())),
                (None, None) => None,
            }
        };
        let Some((own, entry)) = entry else {
            return Tried::Clear;
        };
        let held = || {
            let (command, reason) = self.owed_barrier(id).unwrap_or_else(|| {
                (
                    entry.command().cloned(),
                    format!("zone {id} owes the result of a change of records"),
                )
            });
            Tried::Held { command, reason }
        };
        let result = match &entry {
            Owed::Result(result) if own => result,
            _ => return held(),
        };
        let gone = self.is_gone(id, result);
        let ledger = match &result.kind {
            OwedKind::Applied { version, body, .. } => state::RecordSettlement::Applied {
                version: Some(*version),
                body: body.clone(),
            },
            OwedKind::Refused {
                status,
                problem,
                body,
                ..
            } => state::RecordSettlement::Failed {
                status: *status,
                problem: problem.clone(),
                body: body.clone(),
            },
            OwedKind::Landed { served } => {
                // A zone that a generation deleted has no version to give: the change settles
                // `applied` with none, as a recovery whose revision does not read settles it.
                let version = match gone {
                    true => None,
                    false => match self.version_at(id, result.restore()) {
                        Some(version) => Some(version),
                        None => return self.still_owed(id, result, Owing::Unversioned),
                    },
                };
                #[cfg(test)]
                if let Some(after) = AFTER_TRY_VERSION.with(|hook| hook.borrow_mut().take()) {
                    after(self);
                }
                // The clock is read once, and only where the row lets the settlement be tried.
                let sampled = std::cell::OnceCell::new();
                let now = || *sampled.get_or_init(clock);
                let found = match self.try_landed(result, *served, version.as_deref(), &now) {
                    Found::Unsure => self.try_landed(result, *served, version.as_deref(), &now),
                    found => found,
                };
                return self.tried(id, result, gone, found);
            }
            OwedKind::Append { .. } => return held(),
        };
        let now = clock();
        let call = || {
            ledger_call()?;
            self.control
                .settle_record_change(&result.key, &result.command, now, |_| ledger.clone())
        };
        let found = match self.found(result, call()) {
            Found::Unsure => self.found(result, call()),
            found => found,
        };
        self.tried(id, result, gone, found)
    }

    /// The barrier of a writer of the journal of zone `id`, right after it takes the lock of the
    /// applier and before any read (task 7a3): the try of what the zone owes, with `clock` read
    /// only where a settlement is tried.
    pub(in crate::command) fn tried_barrier(
        &self,
        id: &zone::ZoneId,
        clock: &dyn Fn() -> i64,
    ) -> Barrier {
        match self.try_owed(id, clock) {
            Tried::Clear | Tried::Settled => Barrier::Open,
            Tried::Owed { command, reason } => Barrier::Owed {
                command: Some(command),
                reason,
            },
            Tried::Held { command, reason } => Barrier::Owed { command, reason },
            Tried::Stopped { reason } => Barrier::Stopped { reason },
        }
    }

    /// Try the result that each zone owes, at the wall clock of the checkpoints, for a generation
    /// right after the lock ([`ConfigManager::hold_applying_tried`]). A result that stays owed
    /// holds its zone, and the generation goes on. It gives each zone that the try stopped, with
    /// the reason.
    pub(in crate::command) fn try_every_owed(&self) -> Vec<(zone::ZoneId, String)> {
        self.owed_zones()
            .into_iter()
            .filter_map(|id| match self.try_owed(&id, &|| self.wall_now()) {
                Tried::Stopped { reason } => Some((id, reason)),
                _ => None,
            })
            .collect()
    }

    /// What the try of `result` of zone `id` comes to where the ledger said `found`: the steps
    /// after the ledger, in their order. `gone` says that the zone no longer holds the journal of
    /// the result.
    fn tried(&self, id: &zone::ZoneId, result: &OwedResult, gone: bool, found: Found) -> Tried {
        match found {
            Found::Done => {
                tracing::info!(zone = %id, command = %result.command, gone, "settled an owed change of records");
                #[cfg(test)]
                if crashes_after(TryStep::Ledger) {
                    return Tried::Settled;
                }
                if !gone {
                    self.put_back(id, result);
                    // A move that waits on this result takes its head back from the replay of a
                    // generation that ran since, where everything agrees (ADR-300).
                    self.reconcile_waiting_head(id, &result.command, result.restore());
                }
                #[cfg(test)]
                if crashes_after(TryStep::Head) {
                    return Tried::Settled;
                }
                self.forget_owed(id, &result.command);
                // A move of the serial that waited for this result wakes, where its candidate
                // still stands (W8-003).
                self.wake_owed_move(id, &result.command, gone);
                Tried::Settled
            }
            Found::Disagrees(what) if gone => {
                tracing::error!(zone = %id, command = %result.command, %what, "a change of records of a zone that is gone and the ledger disagree");
                self.forget_owed(id, &result.command);
                self.wake_owed_move(id, &result.command, gone);
                Tried::Settled
            }
            Found::Disagrees(what) => {
                let reason = stop_reason(&result.command, &what);
                tracing::error!(zone = %id, command = %result.command, %what, "a change of records and the ledger disagree");
                if let Some(Head::At { place, .. }) = self.head(id) {
                    self.set_head(id, Head::Unsettled { known: place });
                }
                self.stop_zone(id, &reason);
                #[cfg(test)]
                if crashes_after(TryStep::Stop) {
                    return Tried::Stopped { reason };
                }
                self.forget_owed(id, &result.command);
                Tried::Stopped { reason }
            }
            Found::Unsure => self.still_owed(id, result, Owing::Ledger),
        }
    }

    /// The result of zone `id` still owed after a try, for the reason `owing`, warned once.
    fn still_owed(&self, id: &zone::ZoneId, result: &OwedResult, owing: Owing) -> Tried {
        self.warn_once(id, &result.command, owing);
        let reason = self.owed_barrier(id).map_or_else(
            || format!("zone {id} owes the result of a change of records"),
            |(_, reason)| reason,
        );
        Tried::Owed {
            command: result.command.clone(),
            reason,
        }
    }

    /// The version of the records of zone `id` were its head `head`, as the view of the zones as
    /// they stand now gives it, with no head set and no view stored. `None` where the revision
    /// that runs is not the one of `head`, so the files of that revision are not the files that
    /// run, or the view gives none.
    fn version_at(&self, id: &zone::ZoneId, head: Head) -> Option<String> {
        self.built_view()?.records_version_at(id, head)
    }

    /// One try of the settlement `applied` of the change `served` of `result`, whose version is
    /// `version`. The row of the key is read first: a pending row, or a row settled `applied`, of
    /// the place and the revision of the change goes on; a row of another place or another
    /// revision, and a row settled another way, disagree; a key with no row of the command reads
    /// as the audit took it. Then `now` is read, and the settlement is built from the outcomes of
    /// the row that the ledger passes, so a row settled `applied` before is done only where it
    /// holds that same version and body.
    fn try_landed(
        &self,
        result: &OwedResult,
        served: super::super::super::updates::Served,
        version: Option<&str>,
        now: &dyn Fn() -> i64,
    ) -> Found {
        let row = match self.control.record_change_of(&result.key) {
            Ok(Some(row)) if *row.command() == result.command => row,
            Ok(_) => return self.found(result, Ok(state::SettledRecordChange::Gone)),
            Err(_) => return Found::Unsure,
        };
        let bound =
            row.revision() == served.revision() && super::row_place(&row) == Some(served.place());
        let read = match (outcomes_of(&row), bound) {
            (Some(outcomes), true) => outcomes.clone(),
            (_, _) if matches!(row.result(), state::RecordResult::Pending { .. }) => {
                return Found::Disagrees(String::from(
                    "the row of the change names another place or another revision",
                ));
            }
            (_, _) => {
                return Found::Disagrees(format!(
                    "the ledger holds it {}",
                    super::settled_words(&row)
                ));
            }
        };
        let version = match version {
            Some(text) => match super::super::version_octets(text) {
                Some(octets) => Some((text, state::RecordsVersion::new(octets))),
                None => return Found::Unsure,
            },
            None => None,
        };
        let body_of = |outcomes: &state::RecordOutcomes| {
            state::AnswerBody::new(super::super::super::record_answer::change_body(
                &result.command,
                super::super::super::record_answer::ChangeResult::Applied {
                    version: version.map(|(text, _)| text),
                },
                outcomes,
            ))
        };
        let Some(read_body) = body_of(&read) else {
            return Found::Unsure;
        };
        #[cfg(test)]
        if let Some(after) = AFTER_ROW_READ.with(|hook| hook.borrow_mut().take()) {
            after(self);
        }
        let at = now();
        if ledger_call().is_err() {
            return Found::Unsure;
        }
        let settled = self
            .control
            .settle_record_change(&result.key, &result.command, at, |row| {
                state::RecordSettlement::Applied {
                    version: version.map(|(_, octets)| octets),
                    body: outcomes_of(row).and_then(body_of).unwrap_or(read_body),
                }
            });
        self.found(result, settled)
    }

    /// What the answer `settled` of the ledger to the settlement of `result` says. A key with no
    /// row of the command is a settlement that the audit took (ADR-161) where the command row is
    /// gone too, or where it holds the end of the result: `activated` with the place of the
    /// change as its one place, or `failed` with the problem of the refusal as the ledger keeps
    /// it. Anything else disagrees. A read that fails is unsure.
    fn found(
        &self,
        result: &OwedResult,
        settled: Result<state::SettledRecordChange, state::StoreError>,
    ) -> Found {
        match settled {
            Ok(state::SettledRecordChange::Now(_) | state::SettledRecordChange::Already(_)) => {
                Found::Done
            }
            Ok(state::SettledRecordChange::Otherwise(row)) => Found::Disagrees(format!(
                "the ledger holds it {}",
                super::settled_words(&row)
            )),
            Err(error @ state::StoreError::PlaceHeld { .. }) => Found::Disagrees(error.to_string()),
            Ok(state::SettledRecordChange::Gone) => match self.control.get(&result.command) {
                Ok(None) => Found::Done,
                Ok(Some(command)) => {
                    let ended = match &result.kind {
                        OwedKind::Applied { served, .. } | OwedKind::Landed { served } => {
                            let Ok(places) = self.places_of(&result.command) else {
                                return Found::Unsure;
                            };
                            command.state == CommandState::Activated
                                && places.as_slice() == [served.place()]
                        }
                        OwedKind::Refused { problem, .. } => {
                            command.state == CommandState::Failed
                                && command.problem.as_deref() == Some(kept_problem(problem))
                        }
                        OwedKind::Append { .. } => false,
                    };
                    match ended {
                        true => Found::Done,
                        false => Found::Disagrees(String::from(
                            "the ledger holds no row of it, and its command did not end as it owes",
                        )),
                    }
                }
                Err(_) => Found::Unsure,
            },
            Err(_) => Found::Unsure,
        }
    }

    /// The places of `command` in the ledger.
    fn places_of(
        &self,
        command: &CommandId,
    ) -> Result<Vec<state::JournalPlace>, state::StoreError> {
        #[cfg(test)]
        if PLACES_FAILS.with(|fails| fails.replace(fails.get().saturating_sub(1))) > 0 {
            return Err(super::fault_error());
        }
        self.control.places_of(command)
    }

    /// Put the head of zone `id` back at what the settled `result` restores: the change of an
    /// `applied`, or the journal before a refused append. It goes back where the head is still the
    /// one that the owed result left, or that a hold made of it (`Unsettled` at that place, or that
    /// head itself), and the revision that runs is the revision of the row (ADR-095 Decision 6).
    /// Otherwise the head stays, and a start reads the zone again.
    fn put_back(&self, id: &zone::ZoneId, result: &OwedResult) {
        let restore = result.restore();
        let Head::At {
            place, revision, ..
        } = restore
        else {
            return;
        };
        let running = self.live.as_ref().map(|live| live.snapshot().revision);
        let left = match self.head(id) {
            Some(Head::Unsettled { known }) => known == place,
            Some(head) => head == restore,
            None => false,
        };
        if left && running == Some(revision) {
            self.set_head(id, restore);
        }
    }

    /// Whether zone `id` no longer holds the journal of `result`: it has no head, or a head of
    /// another journal, because a generation deleted it, made it again, or serves it at its files
    /// ([`ConfigManager::detach_owed_at_files`]).
    fn is_gone(&self, id: &zone::ZoneId, result: &OwedResult) -> bool {
        let journal = |head: Head| match head {
            Head::At { place, .. } | Head::Unsettled { known: place } => place.journal,
        };
        self.head(id).map(journal) != Some(journal(result.restore()))
    }

    /// Drop the head of each zone that owes a decided result or a change with no version known
    /// and that a generation names served at its files (`at_files`): the generation replayed no
    /// journal of it, and this process holds it not stopped, as after a rollback, or a delete
    /// and a create of the zone in one generation (ADR-079). The zone then holds no head of the
    /// journal of the result, so its try settles the ledger alone, and no `Unsettled` head is
    /// left behind (task 7a2a). A zone held stopped keeps its head, and so does an append that did
    /// not settle, for task 7b. A zone that the generation no longer holds lost its head already.
    pub(in crate::command) fn detach_owed_at_files(&self, at_files: &[zone::ZoneId]) {
        let at_files: Vec<zone::ZoneId> = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(id, entry)| match (id, entry) {
                (Some(id), Owed::Result(result))
                    if !matches!(result.kind, OwedKind::Append { .. }) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })
            .filter(|id| at_files.contains(id))
            .collect();
        let mut heads = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for id in at_files {
            heads.remove(&id);
        }
    }

    /// Forget the owed entry of zone `id`, where it is still the entry of `command`.
    fn forget_owed(&self, id: &zone::ZoneId, command: &CommandId) {
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if owed
            .get(&Some(id.clone()))
            .is_some_and(|entry| entry.command() == Some(command))
        {
            owed.remove(&Some(id.clone()));
        }
    }

    /// Log once, for the entry of `command`, that a try left it owed for the reason `owing`.
    fn warn_once(&self, id: &zone::ZoneId, command: &CommandId, owing: Owing) {
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(Owed::Result(result)) = owed.get_mut(&Some(id.clone()))
            && result.command == *command
            && !result.warned
        {
            result.warned = true;
            warn_owed(id, command, owing);
        }
    }
}

/// Why a try left a result owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Owing {
    /// The ledger did not answer twice.
    Ledger,
    /// The version of a change served with no version known is not known in the revision that
    /// runs, or for a zone stopped.
    Unversioned,
}

/// Log that a try left the result of `command` owed in zone `id`, for the reason `owing`. The one
/// place that logs the warning counts it for the tests too, so the count cannot leave the log
/// behind.
fn warn_owed(id: &zone::ZoneId, command: &CommandId, owing: Owing) {
    #[cfg(test)]
    {
        WARNINGS.with(|warnings| warnings.set(warnings.get() + 1));
        LAST_WARNING.with(|last| last.set(Some(owing)));
    }
    tracing::warn!(zone = %id, %command, "{}", owing_words(owing));
}

/// The words of the warning that a try left a result owed, for the reason `owing`.
fn owing_words(owing: Owing) -> &'static str {
    match owing {
        Owing::Ledger => {
            "the ledger did not take the owed result of a change of records, and the zone takes no \
             change of its journal until it does"
        }
        Owing::Unversioned => {
            "the version of the records after an owed change of records is not known in the \
             revision that runs, so the zone takes no change of its journal until a start settles \
             it"
        }
    }
}

/// The outcomes that `row` holds, pending or settled `applied`.
fn outcomes_of(row: &state::RecordChange) -> Option<&state::RecordOutcomes> {
    match row.result() {
        state::RecordResult::Pending { outcomes, .. }
        | state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { outcomes, .. },
            ..
        } => Some(outcomes),
        state::RecordResult::Settled { .. } => None,
    }
}

/// A call of a try to the ledger, which a test counts and makes fail.
fn ledger_call() -> Result<(), state::StoreError> {
    #[cfg(test)]
    {
        LEDGER_CALLS.with(|calls| calls.set(calls.get() + 1));
        if LEDGER_FAILS.with(|fails| fails.replace(fails.get().saturating_sub(1))) > 0 {
            return Err(super::fault_error());
        }
    }
    Ok(())
}

/// The problem of a command as the ledger keeps it: cut to [`state::MAX_TEXT`] bytes at a
/// character, as `state` cuts it when it settles the command.
fn kept_problem(problem: &str) -> &str {
    let mut end = problem.len().min(state::MAX_TEXT);
    while !problem.is_char_boundary(end) {
        end -= 1;
    }
    &problem[..end]
}

#[cfg(test)]
mod writers;

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::fixture::{Pending, pending_row};
    use super::super::{
        FAULT, FAULT_WITNESS, Fault, Served, Settled, Settlement, Settling, append_refused,
    };
    use super::*;
    use crate::command::updates::ZoneState;

    /// The kinds that a test owes.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum Kind {
        Witnessed,
        Unwitnessed,
        Refused,
    }

    /// A zone that owes a settlement of `kind` that the ledger did not take twice, and its change
    /// served where it is `applied`. A refusal has the problem `problem`.
    fn owing_with(kind: Kind, problem: &str) -> (Pending, Option<Served>) {
        let row = pending_row(false);
        let (settlement, served) = match kind {
            Kind::Refused => (append_refused(&row.command, problem).unwrap(), None),
            _ => {
                let served = row.land();
                let settlement = Settlement::Applied {
                    served,
                    version: state::RecordsVersion::new([5; 16]),
                    body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
                };
                (settlement, Some(served))
            }
        };
        let settled = {
            let _held = row.manager.hold_applying().unwrap();
            FAULT.with(|fault| fault.set(Some(Fault::BothFail)));
            FAULT_WITNESS.with(|fault| fault.set(kind == Kind::Unwitnessed));
            let of = Settling::new(row.sent.key(), &row.command, &row.id, row.before);
            row.manager.settle(&of, settlement, 120)
        };
        assert!(matches!(settled, Settled::Owed), "{settled:?}");
        (row, served)
    }

    /// Run `payload` as a generation while the zone still owes its result: the try of the
    /// generation (task 7a4) finds a ledger that fails, so the generation goes on with the zone
    /// held.
    pub(super) fn held_generation(
        manager: &ConfigManager,
        name: &str,
        payload: crate::Payload,
        now: i64,
    ) {
        LEDGER_FAILS.with(|fails| fails.set(2));
        manager
            .submit(crate::command::tests::command(name, payload), now)
            .unwrap();
        LEDGER_FAILS.with(|fails| fails.set(0));
        // The warning of that try is one for the entry, and a test of a later warning counts from
        // none.
        if let Some(Owed::Result(result)) = manager.owed.lock().unwrap().values_mut().next() {
            result.warned = false;
        }
    }

    pub(super) fn owing(kind: Kind) -> (Pending, Option<Served>) {
        owing_with(kind, "the journal refused it")
    }

    fn try_at(row: &Pending, now: i64) -> Tried {
        let _held = row.manager.hold_applying().unwrap();
        row.manager.try_owed(&row.id, &|| now)
    }

    /// A try whose clock gives a new time at each call, and the times that it gave.
    fn try_counted(row: &Pending) -> (Tried, Vec<i64>) {
        let given = std::cell::RefCell::new(Vec::new());
        let clock = || {
            let mut given = given.borrow_mut();
            let now = 1000 + 7 * i64::try_from(given.len()).unwrap();
            given.push(now);
            now
        };
        let tried = {
            let _held = row.manager.hold_applying().unwrap();
            row.manager.try_owed(&row.id, &clock)
        };
        (tried, given.into_inner())
    }

    /// A try whose clock fails the test where it is called.
    fn try_unclocked(row: &Pending) -> Tried {
        let _held = row.manager.hold_applying().unwrap();
        row.manager.try_owed(&row.id, &|| {
            panic!("a try that settles nothing reads no clock")
        })
    }

    /// The time at which the row of `row` is settled, where it is.
    pub(super) fn settled_at(row: &Pending) -> Option<i64> {
        match row
            .manager
            .control
            .stored_record_change(&row.sent.key(), 2000)
            .unwrap()
            .unwrap()
            .result()
        {
            state::RecordResult::Settled { at, .. } => Some(*at),
            state::RecordResult::Pending { .. } => None,
        }
    }

    fn owed_result(row: &Pending) -> OwedResult {
        match row.owed() {
            Some(Owed::Result(result)) => *result,
            other => panic!("{other:?}"),
        }
    }

    /// The row of `row` settled `failed` by another writer, so the try disagrees.
    fn settled_otherwise(row: &Pending) {
        let Settlement::Refused {
            status,
            problem,
            body,
        } = append_refused(&row.command, "first").unwrap()
        else {
            panic!("a refusal");
        };
        row.manager
            .control
            .settle_record_change(&row.sent.key(), &row.command, 125, |_| {
                state::RecordSettlement::Failed {
                    status,
                    problem,
                    body,
                }
            })
            .unwrap();
    }

    /// An owed settlement that the ledger takes at a try is settled: the row holds it at the one
    /// time that the clock gave, the head of an `applied` goes back to the change, the head of a
    /// refused append stays before it, and the entry goes.
    #[test]
    fn an_owed_settlement_settles_at_a_try() {
        for kind in [Kind::Witnessed, Kind::Unwitnessed, Kind::Refused] {
            let (row, served) = owing(kind);
            let (tried, given) = try_counted(&row);
            assert_eq!(tried, Tried::Settled, "{kind:?}");
            assert_eq!(given, [1000], "{kind:?}");
            assert_eq!(settled_at(&row), Some(1000), "{kind:?}");
            let head = served.map_or(row.before.head(), Served::head);
            assert_eq!(row.manager.head(&row.id), Some(head), "{kind:?}");
            assert!(row.owed().is_none(), "{kind:?}");
            assert_eq!(try_unclocked(&row), Tried::Clear, "{kind:?}");
        }
    }

    /// The head goes back only where it is still the head that the failure left: a head that
    /// moved stays. The ledger is settled all the same.
    #[test]
    fn a_try_puts_back_only_the_head_that_the_failure_left() {
        let (row, served) = owing(Kind::Unwitnessed);
        row.manager.set_head(&row.id, row.before.head());
        assert_eq!(try_at(&row, 130), Tried::Settled);
        assert!(settled_at(&row).is_some());
        assert_eq!(row.manager.head(&row.id), Some(row.before.head()));
        assert_ne!(Some(row.before.head()), served.map(Served::head));
    }

    /// A try after a generation that replays the zone writes the ledger alone, as ADR-095
    /// Decision 6 has it: the revision that runs is not the revision of the row, so the head
    /// stays `Unsettled`, and a start reads the zone again. For each kind of a decided result.
    #[test]
    fn a_try_after_a_generation_writes_the_ledger_alone() {
        for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
            let (row, served) = owing(kind);
            let place = served.map_or(row.before.place(), Served::place);
            held_generation(
                &row.manager,
                "note",
                crate::command::updates::tests::note(),
                125,
            );
            let held = Some(Head::Unsettled { known: place });
            assert_eq!(row.manager.head(&row.id), held, "{kind:?}");
            assert_eq!(try_at(&row, 130), Tried::Settled, "{kind:?}");
            assert!(settled_at(&row).is_some(), "{kind:?}");
            assert!(row.owed().is_none(), "{kind:?}");
            assert_eq!(row.manager.head(&row.id), held, "{kind:?}");
        }
    }

    /// A zone that holds a head of another journal before the try, as one made again with
    /// another journal would, is another life of the zone: the try settles the ledger alone and
    /// leaves that head, and a ledger that disagrees stops no zone.
    #[test]
    fn a_try_leaves_a_head_of_another_journal() {
        for disagrees in [false, true] {
            a_try_leaves_a_head_of_another_journal_where(disagrees);
        }
    }

    fn a_try_leaves_a_head_of_another_journal_where(disagrees: bool) {
        let (row, served) = owing(Kind::Unwitnessed);
        if disagrees {
            settled_otherwise(&row);
        }
        let Head::At {
            place,
            history,
            revision,
            header_base,
        } = served.unwrap().head()
        else {
            panic!("a head At");
        };
        let other = Head::At {
            place: state::JournalPlace {
                journal: [0xee; 16],
                ..place
            },
            history,
            revision,
            header_base,
        };
        row.manager.set_head(&row.id, other);
        assert_eq!(try_at(&row, 130), Tried::Settled, "{disagrees}");
        assert!(settled_at(&row).is_some(), "{disagrees}");
        assert!(row.owed().is_none(), "{disagrees}");
        assert_eq!(row.manager.head(&row.id), Some(other), "{disagrees}");
        assert!(
            row.manager.stopped.lock().unwrap().is_empty(),
            "{disagrees}"
        );
    }

    /// A zone that a generation serves at its files no longer holds the journal of the result:
    /// a rollback that lists it unmarked (ADR-079), and a delete and a create of its files in one
    /// generation. The generation drops its head, so the try settles the ledger alone and leaves
    /// no `Unsettled` head behind (task 7a2a). For each kind of a decided result.
    #[test]
    fn a_try_of_a_zone_that_a_generation_serves_at_its_files() {
        use crate::Payload;
        for case in ["rollback", "one generation"] {
            for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
                let (row, _) = owing(kind);
                let at =
                    |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
                let file = |name: &str, content: &str| Payload::CreateFile {
                    path: at(name),
                    content: content.into(),
                };
                let generation = |name: &str, payload: Payload, now: i64| {
                    held_generation(&row.manager, name, payload, now);
                };
                match case {
                    "rollback" => {
                        generation("note", crate::command::updates::tests::note(), 124);
                        generation("back", Payload::Rollback { to: 1 }, 125);
                    }
                    _ => {
                        crate::command::hand_edit::uncheck_hand_edits();
                        generation(
                            "again",
                            Payload::Batch(vec![
                                Payload::DeleteFile {
                                    path: at("zone.toml"),
                                },
                                Payload::DeleteFile {
                                    path: at("records.zone"),
                                },
                                file("zone.toml", crate::command::tests::ZONE_META),
                                file(
                                    "records.zone",
                                    &format!(
                                        "{}x 3600 IN A 192.0.2.77\n",
                                        crate::command::tests::ZONE_RECORDS
                                    ),
                                ),
                            ]),
                            125,
                        );
                    }
                }
                assert_eq!(row.manager.head(&row.id), None, "{case}, {kind:?}");
                LEDGER_CALLS.with(|calls| calls.set(0));
                assert_eq!(try_at(&row, 130), Tried::Settled, "{case}, {kind:?}");
                assert_eq!(
                    LEDGER_CALLS.with(std::cell::Cell::get),
                    1,
                    "{case}, {kind:?}"
                );
                assert!(settled_at(&row).is_some(), "{case}, {kind:?}");
                assert!(row.owed().is_none(), "{case}, {kind:?}");
                assert_eq!(row.manager.head(&row.id), None, "{case}, {kind:?}");
                assert!(
                    row.manager.stopped.lock().unwrap().is_empty(),
                    "{case}, {kind:?}"
                );
            }
        }
    }

    /// A zone that this process holds stopped is not at its files for a generation: it keeps
    /// its head and its entry through the generation, for each kind of a decided result.
    #[test]
    fn a_zone_held_stopped_keeps_its_head_through_a_generation() {
        for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
            let (row, _) = owing(kind);
            row.manager.stop_zone(&row.id, "a test stops the zone");
            let head = row.manager.head(&row.id);
            assert!(head.is_some(), "{kind:?}");
            held_generation(
                &row.manager,
                "note",
                crate::command::updates::tests::note(),
                125,
            );
            assert_eq!(row.manager.head(&row.id), head, "{kind:?}");
            assert!(row.owed().is_some(), "{kind:?}");
        }
    }

    /// A result of a zone that a generation deleted settles the ledger alone: no head goes back,
    /// no zone stops, and the entry goes (task 7a2a). The restore is bound to the journal of the
    /// zone, which is its lineage (ADR-079). A zone made again over the journal that the
    /// generation kept is of that lineage, but the generation lists it unmarked at its files, so
    /// it holds no head of the journal, and the try puts none back: the zone stays at its files,
    /// as ADR-079 has it. A zone made again with another journal is another lineage, so the
    /// result holds it only until the try, and a client update of it then goes on.
    #[test]
    fn a_try_of_a_zone_that_a_generation_deleted() {
        use crate::Payload;
        use crate::command::updates::tests::{add, command as update};
        let generation = held_generation;
        for case in ["deleted", "kept journal", "another journal"] {
            let (row, _) = owing(Kind::Unwitnessed);
            let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
            generation(
                &row.manager,
                "delete",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: at("zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: at("records.zone"),
                    },
                ]),
                125,
            );
            assert_eq!(row.manager.head(&row.id), None, "{case}");
            let journal = row
                ._dir
                .path()
                .join("state")
                .join(crate::zones::DIR)
                .join("example-test")
                .join(crate::journal::FILE);
            assert!(journal.exists(), "{case}: the generation keeps the journal");
            if case == "another journal" {
                std::fs::remove_file(&journal).unwrap();
            }
            if case != "deleted" {
                let file = |name: &str, content: &str| Payload::CreateFile {
                    path: at(name),
                    content: content.into(),
                };
                generation(
                    &row.manager,
                    "again",
                    Payload::Batch(vec![
                        file("zone.toml", crate::command::tests::ZONE_META),
                        file("records.zone", crate::command::tests::ZONE_RECORDS),
                    ]),
                    126,
                );
                assert_eq!(row.manager.head(&row.id), None, "{case}: at its files");
                // A writer whose try finds a ledger that fails is held by the old result.
                LEDGER_FAILS.with(|fails| fails.set(2));
                let held = row
                    .manager
                    .submit_update(update("u8", add("x", 7)), 127)
                    .expect_err("the old result holds the zone until a try");
                assert!(
                    held.to_string().contains("owes the result"),
                    "{case}: {held}"
                );
            }
            LEDGER_CALLS.with(|calls| calls.set(0));
            assert_eq!(try_at(&row, 130), Tried::Settled, "{case}");
            assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 1, "{case}");
            assert!(settled_at(&row).is_some(), "{case}");
            assert!(row.owed().is_none(), "{case}");
            assert_eq!(row.manager.head(&row.id), None, "{case}");
            assert!(row.manager.stopped.lock().unwrap().is_empty(), "{case}");
            let next = row.manager.submit_update(update("u9", add("y", 8)), 140);
            match case {
                "another journal" => {
                    next.unwrap();
                    assert!(matches!(row.manager.head(&row.id), Some(Head::At { .. })));
                }
                "kept journal" => {
                    let refused = next.expect_err("an unmarked zone takes no update");
                    assert!(refused.to_string().contains("unmarked"), "{refused}");
                }
                _ => assert!(next.is_err(), "no zone"),
            }
        }
    }

    /// A disagreement of a result of a zone that a generation deleted is logged, and the entry
    /// goes, with no zone stopped.
    #[test]
    fn a_disagreement_of_a_deleted_zone_stops_no_zone() {
        use crate::Payload;
        let (row, _) = owing(Kind::Witnessed);
        settled_otherwise(&row);
        let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        held_generation(
            &row.manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: at("zone.toml"),
                },
                Payload::DeleteFile {
                    path: at("records.zone"),
                },
            ]),
            125,
        );
        assert_eq!(try_at(&row, 130), Tried::Settled);
        assert!(row.owed().is_none());
        assert!(row.manager.stopped.lock().unwrap().is_empty());
    }

    /// A refused append whose head a hold made `Unsettled` before the try gets its head back
    /// before the append, so the next change of records of the zone is not refused for it.
    #[test]
    fn a_try_puts_back_the_head_of_a_refusal_that_a_hold_left() {
        let (row, _) = owing(Kind::Refused);
        row.manager.hold_owed_heads();
        assert_eq!(
            row.manager.head(&row.id),
            Some(Head::Unsettled {
                known: row.before.place()
            })
        );
        assert_eq!(try_at(&row, 130), Tried::Settled);
        assert_eq!(row.manager.head(&row.id), Some(row.before.head()));
        let next = super::super::super::tests::submission("example-test", "k2", None, "op");
        let answered = row
            .manager
            .submit_record_change(&next, &|| 140, &|| true, &|| 140);
        let stored = row
            .manager
            .control
            .stored_record_change(&next.key(), 2000)
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                stored.result(),
                state::RecordResult::Settled {
                    settled: state::RecordSettled::Applied { .. },
                    ..
                }
            ),
            "{answered:?}: {stored:?}"
        );
    }

    /// A ledger that fails twice at a try leaves the result owed with its reason, and the head of
    /// an `applied` stays `Unsettled` at the change. A later try settles it.
    #[test]
    fn a_ledger_that_fails_leaves_the_result_owed() {
        for kind in [Kind::Witnessed, Kind::Unwitnessed] {
            let (row, served) = owing(kind);
            let head = row.manager.head(&row.id);
            if kind == Kind::Unwitnessed {
                assert_eq!(
                    head,
                    Some(Head::Unsettled {
                        known: served.unwrap().place()
                    })
                );
            }
            for _ in 0..2 {
                LEDGER_FAILS.with(|fails| fails.set(2));
                let tried = try_at(&row, 130);
                assert!(
                    matches!(&tried, Tried::Owed { command, reason } if *command == row.command
                        && reason.contains("whose settlement the ledger did not take")),
                    "{kind:?}: {tried:?}"
                );
                assert!(!tried.goes_on());
                assert!(row.owed().is_some(), "{kind:?}");
                assert_eq!(row.manager.head(&row.id), head, "{kind:?}");
            }
            assert_eq!(try_at(&row, 140), Tried::Settled, "{kind:?}");
        }
    }

    /// A result that stays owed warns once for its entry, however often a try fails. The count is
    /// the one that [`warn_owed`] keeps beside its log line. The log line itself is not captured,
    /// because a capture of the log is flaky on the machines that run the tests.
    #[test]
    fn a_result_that_stays_owed_warns_once() {
        let (row, _) = owing(Kind::Witnessed);
        WARNINGS.with(|warnings| warnings.set(0));
        assert!(!owed_result(&row).warned);
        for _ in 0..3 {
            LEDGER_FAILS.with(|fails| fails.set(2));
            assert!(matches!(try_at(&row, 130), Tried::Owed { .. }));
            assert!(owed_result(&row).warned);
        }
        assert_eq!(WARNINGS.with(std::cell::Cell::get), 1);
        assert_eq!(LAST_WARNING.with(std::cell::Cell::get), Some(Owing::Ledger));
        assert_eq!(try_at(&row, 140), Tried::Settled);
        assert_eq!(WARNINGS.with(std::cell::Cell::get), 1);
    }

    /// A row that the ledger settled otherwise, and a place that another command holds, stop the
    /// zone at a try, with the reason word for word, and the entry goes.
    #[cfg(debug_assertions)]
    #[test]
    fn a_try_that_disagrees_stops_the_zone() {
        for case in ["otherwise", "held"] {
            let (row, served) = owing(Kind::Witnessed);
            match case {
                "otherwise" => settled_otherwise(&row),
                _ => {
                    let place = served.unwrap().place();
                    let holder =
                        super::super::super::tests::submission("example-test", "kept", None, "op")
                            .key()
                            .command([8; 16])
                            .unwrap();
                    super::super::super::tests::kept_at(
                        &row.manager,
                        &holder,
                        "example-test",
                        (place.journal, place.sequence),
                    );
                }
            }
            let tried = try_at(&row, 130);
            let Tried::Stopped { reason } = &tried else {
                panic!("{case}: {tried:?}");
            };
            if case == "otherwise" {
                assert_eq!(
                    *reason,
                    stop_reason(&row.command, "the ledger holds it settled as failed (500)")
                );
            }
            assert_eq!(
                row.state(&row.id).map(|(state, _)| state),
                Some(ZoneState::Stopped)
            );
            assert!(row.owed().is_none(), "{case}");
            assert!(!tried.goes_on());
        }
    }

    /// The row of an owed settlement that the audit took (ADR-161). With its command gone too, or
    /// with its command ended as the result owes, the try settles. With its command at
    /// `received`, ended another way, at another place, at no place or at one place more, or
    /// failed with a problem that is only a start of the owed one, the zone stops. A problem
    /// longer than the ledger keeps ends as owed where the ledger holds it cut. A read of the
    /// places that fails once is read again, and one that fails twice leaves the result owed.
    #[cfg(debug_assertions)]
    #[test]
    fn a_try_after_the_audit_took_the_row() {
        let long = "€".repeat(1400);
        assert!(!long.is_char_boundary(state::MAX_TEXT));
        for (kind, case, settles) in [
            (Kind::Witnessed, "both gone", Some(true)),
            (Kind::Witnessed, "command ended", Some(true)),
            (Kind::Refused, "command ended", Some(true)),
            (Kind::Refused, "long problem", Some(true)),
            (Kind::Refused, "another problem", Some(false)),
            (Kind::Refused, "a start of the problem", Some(false)),
            (Kind::Witnessed, "command waits", Some(false)),
            (Kind::Witnessed, "waits at its place", Some(false)),
            (Kind::Witnessed, "another place", Some(false)),
            (Kind::Witnessed, "no place", Some(false)),
            (Kind::Witnessed, "a place more", Some(false)),
            (Kind::Witnessed, "places fail once", Some(true)),
            (Kind::Witnessed, "places fail twice", None),
        ] {
            let problem = match case {
                "long problem" => long.as_str(),
                _ => "the journal refused it",
            };
            let (row, _) = owing_with(kind, problem);
            let owed = owed_result(&row);
            let settled_by_hand = |settlement: state::RecordSettlement| {
                row.manager
                    .control
                    .settle_record_change(&row.sent.key(), &row.command, 125, |_| settlement)
                    .unwrap();
            };
            let failed = |problem: String| match &owed.kind {
                OwedKind::Refused { status, body, .. } => state::RecordSettlement::Failed {
                    status: *status,
                    problem,
                    body: body.clone(),
                },
                _ => panic!("a refusal"),
            };
            match (case, &owed.kind) {
                ("command waits", _) => {}
                (_, OwedKind::Applied { version, body, .. }) => {
                    settled_by_hand(state::RecordSettlement::Applied {
                        version: Some(*version),
                        body: body.clone(),
                    });
                }
                ("another problem", _) => settled_by_hand(failed(String::from("another"))),
                ("a start of the problem", _) => {
                    settled_by_hand(failed(String::from("the journal")));
                }
                (_, OwedKind::Refused { problem, .. }) => settled_by_hand(failed(problem.clone())),
                _ => {}
            }
            let command = row.command.as_str();
            let changed = match case {
                "both gone" => format!(
                    "DELETE FROM command_zones WHERE command = '{command}';
                     DELETE FROM commands WHERE id = '{command}';"
                ),
                "waits at its place" => format!(
                    "UPDATE commands SET state = 'received', finished_at = NULL
                     WHERE id = '{command}';"
                ),
                "another place" => format!(
                    "UPDATE journal_places SET sequence = sequence + 10 WHERE command = '{command}';"
                ),
                "no place" => format!("DELETE FROM journal_places WHERE command = '{command}';"),
                "a place more" => format!(
                    "INSERT INTO journal_places (command, journal, sequence)
                     SELECT command, journal, sequence + 10 FROM journal_places
                     WHERE command = '{command}';"
                ),
                _ => String::new(),
            };
            row.manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER IF EXISTS record_change_zone_stays_on_delete;
                     DROP TRIGGER IF EXISTS record_change_pending_stays;
                     DELETE FROM record_changes WHERE command = '{command}';
                     {changed}"
                ))
                .unwrap();
            PLACES_FAILS.with(|fails| {
                fails.set(match case {
                    "places fail once" => 1,
                    "places fail twice" => 2,
                    _ => 0,
                });
            });
            let tried = try_at(&row, 130);
            match settles {
                Some(true) => assert_eq!(tried, Tried::Settled, "{case}"),
                Some(false) => {
                    assert!(matches!(tried, Tried::Stopped { .. }), "{case}: {tried:?}");
                }
                None => assert!(matches!(tried, Tried::Owed { .. }), "{case}: {tried:?}"),
            }
            assert_eq!(row.owed().is_none(), settles.is_some(), "{case}");
        }
    }

    /// The cut of a problem that the try compares is the cut that `state` keeps: a problem stored
    /// as a command settles, of each width of character and around the bound, reads back as
    /// [`kept_problem`] gives it. A change of either cut fails here.
    #[test]
    fn the_cut_of_a_problem_is_the_cut_that_the_ledger_keeps() {
        for problem in [
            String::from("short"),
            "a".repeat(state::MAX_TEXT),
            "a".repeat(state::MAX_TEXT + 1),
            "\u{e9}".repeat(2100),
            "\u{20ac}".repeat(1400),
            format!("a{}", "\u{1d11e}".repeat(1100)),
        ] {
            let (row, _) = owing(Kind::Refused);
            let OwedKind::Refused { status, body, .. } = owed_result(&row).kind else {
                panic!("a refusal");
            };
            row.manager
                .control
                .settle_record_change(&row.sent.key(), &row.command, 125, |_| {
                    state::RecordSettlement::Failed {
                        status,
                        problem: problem.clone(),
                        body,
                    }
                })
                .unwrap();
            let kept = row
                .manager
                .control
                .get(&row.command)
                .unwrap()
                .unwrap()
                .problem;
            assert_eq!(
                kept.as_deref(),
                Some(kept_problem(&problem)),
                "{}",
                problem.len()
            );
        }
    }

    /// An owed settlement whose row the prune of the window took, in the rounds of the prunes that
    /// the tick runs (task 9), settles at a try with no disagreement. The audit keeps its command.
    #[test]
    fn a_try_after_the_prunes_took_the_row() {
        let (row, _) = owing(Kind::Witnessed);
        let OwedKind::Applied { version, body, .. } = owed_result(&row).kind else {
            panic!("applied");
        };
        row.manager
            .control
            .settle_record_change(&row.sent.key(), &row.command, 125, |_| {
                state::RecordSettlement::Applied {
                    version: Some(version),
                    body,
                }
            })
            .unwrap();
        let far = 125 + 10 * 365 * 24 * 3600;
        let rounds = row
            .manager
            .prune_rounds(&|| far, &|| false, &std::time::Instant::now, 0);
        assert!(
            row.manager
                .control
                .record_change_of(&row.sent.key())
                .unwrap()
                .is_none(),
            "{rounds:?}"
        );
        // The place of the change stays pinned while the zone owes it, because no checkpoint
        // folds its journal, so the audit keeps the command, `activated` at that place.
        assert_eq!(
            row.manager
                .control
                .get(&row.command)
                .unwrap()
                .map(|command| command.state),
            Some(CommandState::Activated),
            "{rounds:?}"
        );
        assert_eq!(try_at(&row, far), Tried::Settled);
        assert!(row.owed().is_none());
    }

    /// A zone whose change the try serves with no version known, as `served`, or at the change
    /// that `at` gives in place of it, and the outcomes of its pending row.
    fn landing(at: impl FnOnce(Served) -> Served) -> (Pending, Served, state::RecordOutcomes) {
        let row = pending_row(false);
        let served = at(row.land());
        {
            // Under the lock, as the landing owes it, so the view published as the lock goes
            // holds the zone with no version.
            let _held = row.manager.hold_applying().unwrap();
            row.manager.owe(
                &row.id,
                OwedResult::landed(row.sent.key(), row.command.clone(), served),
            );
        }
        assert_eq!(
            row.manager.head(&row.id),
            Some(Head::Unsettled {
                known: served.place()
            })
        );
        let stored = row
            .manager
            .control
            .record_change_of(&row.sent.key())
            .unwrap()
            .unwrap();
        let outcomes = outcomes_of(&stored).unwrap().clone();
        (row, served, outcomes)
    }

    /// The body of the answer `applied` of the change of `row`, with `version` and `outcomes`, as
    /// the landing builds it.
    fn applied_body(
        row: &Pending,
        version: Option<&str>,
        outcomes: &state::RecordOutcomes,
    ) -> Vec<u8> {
        crate::command::record_answer::change_body(
            &row.command,
            crate::command::record_answer::ChangeResult::Applied { version },
            outcomes,
        )
    }

    /// The version and the body of the settlement `applied` of the row of `row`, where it holds
    /// one.
    fn settled_applied(row: &Pending) -> Option<(Option<String>, Vec<u8>)> {
        let stored = row
            .manager
            .control
            .stored_record_change(&row.sent.key(), 2000)
            .unwrap()
            .unwrap();
        match stored.result() {
            state::RecordResult::Settled {
                settled: state::RecordSettled::Applied { version, .. },
                body,
                ..
            } => Some((
                version.map(|version| {
                    version
                        .octets()
                        .iter()
                        .map(|octet| format!("{octet:02x}"))
                        .collect()
                }),
                body.as_bytes().to_vec(),
            )),
            _ => None,
        }
    }

    fn version_now(row: &Pending) -> Option<String> {
        row.manager
            .built_view()
            .and_then(|view| view.records_version(&row.id))
    }

    /// The version that the try reads for the change `served` of `row`.
    fn version_of(row: &Pending, served: Served) -> String {
        row.manager
            .built_view()
            .and_then(|view| view.records_version_at(&row.id, served.head()))
            .unwrap()
    }

    /// A change served with no version known settles at a try (task 7a2b). The try reads the
    /// version at the head that it puts back, and no reader sees it before the ledger takes the
    /// settlement: the view built and the view published give none at that point. The row then
    /// holds that version, at the one time that the clock gave, with the body built from its
    /// outcomes byte for byte, and its outcomes as they were. The head goes back to the change,
    /// and the view gives the same version.
    #[test]
    fn a_change_with_no_version_known_settles_at_a_try() {
        let (row, served, outcomes) = landing(|served| served);
        assert_eq!(version_now(&row), None);
        let seen = std::rc::Rc::new(std::cell::Cell::new(false));
        let hook_seen = std::rc::Rc::clone(&seen);
        let id = row.id.clone();
        AFTER_TRY_VERSION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                hook_seen.set(true);
                assert_eq!(
                    manager
                        .built_view()
                        .and_then(|view| view.records_version(&id)),
                    None
                );
                assert_eq!(
                    manager
                        .zone_view()
                        .and_then(|view| view.records_version(&id)),
                    None
                );
                assert!(matches!(manager.head(&id), Some(Head::Unsettled { .. })));
            }));
        });
        let (tried, given) = try_counted(&row);
        assert!(seen.get(), "the hook ran");
        assert_eq!(tried, Tried::Settled);
        assert_eq!(given, [1000]);
        assert_eq!(settled_at(&row), Some(1000));
        let (version, body) = settled_applied(&row).expect("applied");
        let version = version.expect("a version");
        assert_eq!(body, applied_body(&row, Some(&version), &outcomes));
        let stored = row
            .manager
            .control
            .record_change_of(&row.sent.key())
            .unwrap()
            .unwrap();
        assert_eq!(outcomes_of(&stored), Some(&outcomes));
        assert_eq!(row.manager.head(&row.id), Some(served.head()));
        assert_eq!(version_now(&row), Some(version));
        assert!(row.owed().is_none());
    }

    /// A ledger that fails twice leaves a change with no version known owed, and no reader sees a
    /// version: the head stays `Unsettled`. A later try settles it.
    #[test]
    fn a_change_with_no_version_known_stays_owed_where_the_ledger_fails() {
        let (row, served, _) = landing(|served| served);
        LEDGER_FAILS.with(|fails| fails.set(2));
        let tried = try_at(&row, 130);
        assert!(
            matches!(&tried, Tried::Owed { reason, .. } if reason.contains("with no version known")),
            "{tried:?}"
        );
        assert_eq!(
            row.manager.head(&row.id),
            Some(Head::Unsettled {
                known: served.place()
            })
        );
        assert_eq!(version_now(&row), None);
        assert!(settled_applied(&row).is_none());
        assert_eq!(try_at(&row, 140), Tried::Settled);
        assert!(version_now(&row).is_some());
    }

    /// A change with no version known whose version is not known yet stays owed, with no call of
    /// the ledger, no read of the clock and one warning of its own: a zone stopped, a restore of
    /// another revision, and a generation that replays the zone under another revision (ADR-095
    /// Decision 6: the version comes from the files of the revision of the row).
    #[test]
    fn a_change_with_no_version_known_waits_for_its_revision() {
        for case in ["stopped", "another revision", "generation"] {
            let (row, _, _) = landing(|served| match case {
                "another revision" => {
                    let Head::At {
                        place,
                        history,
                        revision,
                        header_base,
                    } = served.head()
                    else {
                        panic!("a head At");
                    };
                    Served::forged(Head::At {
                        place,
                        history,
                        revision: revision + 1,
                        header_base,
                    })
                }
                _ => served,
            });
            match case {
                "stopped" => row.manager.stop_zone(&row.id, "a test stops the zone"),
                "generation" => held_generation(
                    &row.manager,
                    "note",
                    crate::command::updates::tests::note(),
                    125,
                ),
                _ => {}
            }
            LEDGER_CALLS.with(|calls| calls.set(0));
            WARNINGS.with(|warnings| warnings.set(0));
            let tried = try_unclocked(&row);
            assert!(matches!(tried, Tried::Owed { .. }), "{case}: {tried:?}");
            assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{case}");
            assert_eq!(WARNINGS.with(std::cell::Cell::get), 1, "{case}");
            assert_eq!(
                LAST_WARNING.with(std::cell::Cell::get),
                Some(Owing::Unversioned),
                "{case}"
            );
            assert!(row.owed().is_some(), "{case}");
            assert!(settled_applied(&row).is_none(), "{case}");
            assert_eq!(version_now(&row), None, "{case}");
        }
    }

    /// The version that the try reads at a head is the version that the view gives once the head
    /// is set, and none is given before.
    #[test]
    fn the_version_at_a_head_is_the_version_once_the_head_is_set() {
        let (row, served, _) = landing(|served| served);
        let at = row
            .manager
            .built_view()
            .and_then(|view| view.records_version_at(&row.id, served.head()));
        assert!(at.is_some());
        assert_eq!(version_now(&row), None);
        row.manager.set_head(&row.id, served.head());
        assert_eq!(version_now(&row), at);
    }

    /// A change with no version known of a zone that this process holds stopped, through a
    /// generation: the head and the entry stay, and the try leaves the result owed for its
    /// version, with no call of the ledger and no read of the clock.
    #[test]
    fn a_change_with_no_version_known_of_a_zone_held_stopped_stays_owed() {
        let (row, served, _) = landing(|served| served);
        row.manager.stop_zone(&row.id, "a test stops the zone");
        held_generation(
            &row.manager,
            "note",
            crate::command::updates::tests::note(),
            125,
        );
        assert_eq!(
            row.manager.head(&row.id),
            Some(Head::Unsettled {
                known: served.place()
            })
        );
        LEDGER_CALLS.with(|calls| calls.set(0));
        LAST_WARNING.with(|last| last.set(None));
        let tried = try_unclocked(&row);
        assert!(matches!(tried, Tried::Owed { .. }), "{tried:?}");
        assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0);
        assert_eq!(
            LAST_WARNING.with(std::cell::Cell::get),
            Some(Owing::Unversioned)
        );
        assert!(row.owed().is_some());
        assert!(settled_applied(&row).is_none());
    }

    /// The words of each warning that a result stays owed, whole.
    #[test]
    fn each_warning_of_a_result_owed_has_its_words() {
        assert_eq!(
            owing_words(Owing::Ledger),
            "the ledger did not take the owed result of a change of records, and the zone takes no \
             change of its journal until it does"
        );
        assert_eq!(
            owing_words(Owing::Unversioned),
            "the version of the records after an owed change of records is not known in the \
             revision that runs, so the zone takes no change of its journal until a start settles \
             it"
        );
    }

    /// The body of the settlement is built from the row that the ledger passes to it: a row
    /// whose outcomes changed after the first read gives the body of the outcomes it holds then.
    #[cfg(debug_assertions)]
    #[test]
    fn the_body_of_a_change_with_no_version_known_comes_from_the_row_of_the_ledger() {
        let (row, _, _) = landing(|served| served);
        let command = row.command.as_str().to_owned();
        AFTER_ROW_READ.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                manager
                    .control
                    .lock_for_tests()
                    .execute_batch(&format!(
                        "DROP TRIGGER record_change_settles_once;
                         UPDATE record_changes SET serial = serial + 40 WHERE command = '{command}';"
                    ))
                    .unwrap();
            }));
        });
        assert_eq!(try_at(&row, 130), Tried::Settled);
        let stored = row
            .manager
            .control
            .record_change_of(&row.sent.key())
            .unwrap()
            .unwrap();
        let outcomes = outcomes_of(&stored).unwrap().clone();
        let (version, body) = settled_applied(&row).expect("applied");
        assert_eq!(body, applied_body(&row, version.as_deref(), &outcomes));
        assert!(String::from_utf8(body).unwrap().contains("\"serial\":42"));
    }

    /// A settlement whose first call fails after the clock is read settles at the second call, at
    /// the one time that the clock gave.
    #[test]
    fn a_change_with_no_version_known_reads_the_clock_once_across_the_retry() {
        let (row, _, _) = landing(|served| served);
        LEDGER_FAILS.with(|fails| fails.set(1));
        let (tried, given) = try_counted(&row);
        assert_eq!(tried, Tried::Settled);
        assert_eq!(given, [1000]);
        assert_eq!(settled_at(&row), Some(1000));
    }

    /// The row of a change with no version known binds the try (task 7a2c). A row settled
    /// `applied` before with the same version and body is done, and the head goes back. A pending
    /// row of another place or of another revision, a row settled `applied` at another place, or
    /// with another version or another body, a row settled another way, and a row gone while its
    /// command waits, stop the zone. The clock is read only where the ledger compares a
    /// settlement.
    #[cfg(debug_assertions)]
    #[test]
    fn the_row_of_a_change_with_no_version_known_binds_the_try() {
        for case in [
            "exact",
            "another place",
            "another revision",
            "applied elsewhere",
            "another version",
            "another body",
            "otherwise",
            "row gone",
        ] {
            let (row, served, outcomes) = landing(|served| match case {
                "another place" | "applied elsewhere" => {
                    let Head::At {
                        place,
                        history,
                        revision,
                        header_base,
                    } = served.head()
                    else {
                        panic!("a head At");
                    };
                    Served::forged(Head::At {
                        place: state::JournalPlace {
                            sequence: place.sequence + 1,
                            ..place
                        },
                        history,
                        revision,
                        header_base,
                    })
                }
                _ => served,
            });
            let version = version_of(&row, served);
            let applied = |version: [u8; 16], body: Vec<u8>| {
                row.manager
                    .control
                    .settle_record_change(&row.sent.key(), &row.command, 125, |_| {
                        state::RecordSettlement::Applied {
                            version: Some(state::RecordsVersion::new(version)),
                            body: state::AnswerBody::new(body).unwrap(),
                        }
                    })
                    .unwrap();
            };
            let octets = crate::command::record_submit::version_octets(&version).unwrap();
            let command = row.command.as_str().to_owned();
            match case {
                "exact" | "applied elsewhere" => {
                    applied(octets, applied_body(&row, Some(&version), &outcomes));
                }
                "another version" => {
                    applied(
                        [9; 16],
                        applied_body(&row, Some(&"09".repeat(16)), &outcomes),
                    );
                }
                "another body" => applied(octets, b"{}".to_vec()),
                "another revision" => row
                    .manager
                    .control
                    .lock_for_tests()
                    .execute_batch(&format!(
                        "DROP TRIGGER record_change_settles_once;
                         UPDATE record_changes SET revision = revision + 1 \
                         WHERE command = '{command}';"
                    ))
                    .unwrap(),
                "otherwise" => settled_otherwise(&row),
                "row gone" => row
                    .manager
                    .control
                    .lock_for_tests()
                    .execute_batch(&format!(
                        "DROP TRIGGER IF EXISTS record_change_pending_stays;
                         DELETE FROM record_changes WHERE command = '{command}';"
                    ))
                    .unwrap(),
                _ => {}
            }
            // A row settled `applied` at the place and under the revision of the change is
            // compared by the ledger, so its settlement is tried, and the clock read.
            let tried = match case {
                "exact" | "another version" | "another body" => try_at(&row, 130),
                _ => try_unclocked(&row),
            };
            match case {
                "exact" => {
                    assert_eq!(tried, Tried::Settled, "{case}");
                    assert_eq!(row.manager.head(&row.id), Some(served.head()), "{case}");
                    assert_eq!(version_now(&row), Some(version.clone()), "{case}");
                }
                _ => {
                    assert!(matches!(tried, Tried::Stopped { .. }), "{case}: {tried:?}");
                    assert_eq!(
                        row.state(&row.id).map(|(state, _)| state),
                        Some(ZoneState::Stopped),
                        "{case}"
                    );
                    assert_eq!(version_now(&row), None, "{case}");
                }
            }
            assert!(row.owed().is_none(), "{case}");
        }
    }

    /// A change with no version known of a zone that a generation deleted, or serves at its
    /// files after a rollback, settles `applied` with no version, and its answer names none, byte
    /// for byte: no head of its journal gives one (task 7a2c).
    #[test]
    fn a_change_with_no_version_known_of_a_zone_gone_settles_with_none() {
        use crate::Payload;
        for case in ["deleted", "rollback"] {
            let (row, _, outcomes) = landing(|served| served);
            let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
            let generation = |name: &str, payload: Payload, now: i64| {
                held_generation(&row.manager, name, payload, now);
            };
            match case {
                "deleted" => generation(
                    "delete",
                    Payload::Batch(vec![
                        Payload::DeleteFile {
                            path: at("zone.toml"),
                        },
                        Payload::DeleteFile {
                            path: at("records.zone"),
                        },
                    ]),
                    125,
                ),
                _ => {
                    generation("note", crate::command::updates::tests::note(), 124);
                    generation("back", Payload::Rollback { to: 1 }, 125);
                }
            }
            assert_eq!(row.manager.head(&row.id), None, "{case}");
            assert_eq!(try_at(&row, 130), Tried::Settled, "{case}");
            let (version, body) = settled_applied(&row).expect("applied");
            assert_eq!(version, None, "{case}");
            assert_eq!(body, applied_body(&row, None, &outcomes), "{case}");
            assert!(row.owed().is_none(), "{case}");
            assert_eq!(row.manager.head(&row.id), None, "{case}");
        }
    }

    /// A try a day later still finds the row: the settlement reads it with no window.
    #[test]
    fn a_try_past_the_window_settles() {
        let (row, _) = owing(Kind::Witnessed);
        assert_eq!(
            try_at(&row, 130 + state::RECORD_CHANGE_WINDOW + 3600),
            Tried::Settled
        );
        assert!(row.owed().is_none());
    }

    /// A row that a start left, a command that the start could not tell, the hold of every zone
    /// and an append that did not settle are held, with no call of the ledger and no read of the
    /// clock, and the row stays pending. So is a result of the zone's own while an entry holds
    /// every zone, whose head stays `Unsettled`, and the hold of every zone for a row that does not
    /// read, which names no command. A zone that owes nothing is clear, with no read of the
    /// clock.
    #[test]
    fn a_try_holds_what_it_does_not_decide() {
        for case in [
            "started",
            "undecided",
            "every",
            "own and every",
            "unread",
            "append",
        ] {
            let (row, served) = match case {
                "own and every" => owing(Kind::Unwitnessed),
                _ => (pending_row(false), None),
            };
            if case != "own and every" {
                assert_eq!(try_unclocked(&row), Tried::Clear, "{case}");
            }
            let command = row.command.clone();
            let (key, entry) = match case {
                "started" => (
                    Some(row.id.clone()),
                    Owed::started(command, crate::command::Until::LaterBuild),
                ),
                "undecided" => (Some(row.id.clone()), Owed::Undecided { command }),
                "every" | "own and every" => (
                    None,
                    Owed::started(command, crate::command::Until::LaterBuild),
                ),
                "unread" => (
                    None,
                    Owed::Unread {
                        row: String::from("6b31"),
                    },
                ),
                _ => (
                    Some(row.id.clone()),
                    Owed::Result(Box::new(OwedResult::append(
                        row.sent.key(),
                        command,
                        row.before,
                        crate::command::updates::AppendStage::Sync,
                    ))),
                ),
            };
            row.manager.owed.lock().unwrap().insert(key, entry);
            row.manager.hold_owed_heads();
            let head = row.manager.head(&row.id);
            LEDGER_CALLS.with(|calls| calls.set(0));
            let tried = try_unclocked(&row);
            assert!(
                matches!(&tried, Tried::Held { command, .. }
                    if *command == (case != "unread").then(|| row.command.clone())),
                "{case}: {tried:?}"
            );
            assert!(!tried.goes_on());
            assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{case}");
            assert!(settled_at(&row).is_none(), "{case}");
            assert_eq!(row.manager.head(&row.id), head, "{case}");
            if let Some(served) = served {
                let Tried::Held { reason, .. } = &tried else {
                    panic!("held");
                };
                assert!(
                    reason.contains("waits for the recovery of a later build"),
                    "{reason}"
                );
                assert_eq!(
                    row.manager
                        .owed_barrier(&row.id)
                        .map(|(_, reason)| reason)
                        .as_ref(),
                    Some(reason)
                );
                assert_eq!(
                    head,
                    Some(Head::Unsettled {
                        known: served.place()
                    })
                );
                assert!(matches!(owed_result(&row).kind, OwedKind::Applied { .. }));
            }
        }
    }

    /// A crash right after the head went back, with the entry still there: the head is the
    /// change, and the next try finds the settlement there already and finishes. A crash right
    /// after the ledger took the settlement: the head is still `Unsettled` at the change, and the
    /// next start owes nothing for it and serves the change. A crash right after the stop of a
    /// zone that disagrees: the zone is stopped while the entry is still there.
    #[test]
    fn a_try_that_crashes_finishes_after() {
        let (row, served) = owing(Kind::Unwitnessed);
        let served = served.unwrap();
        CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Head)));
        assert_eq!(try_at(&row, 130), Tried::Settled);
        assert!(row.owed().is_some(), "the entry stays");
        assert_eq!(row.manager.head(&row.id), Some(served.head()));
        assert_eq!(try_at(&row, 135), Tried::Settled);
        assert!(row.owed().is_none());
        assert_eq!(row.manager.head(&row.id), Some(served.head()));

        let (row, served) = owing(Kind::Unwitnessed);
        let served = served.unwrap();
        CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Ledger)));
        assert_eq!(try_at(&row, 130), Tried::Settled);
        assert!(settled_at(&row).is_some());
        assert!(row.owed().is_some(), "the entry stays");
        assert_eq!(
            row.manager.head(&row.id),
            Some(Head::Unsettled {
                known: served.place()
            })
        );
        let Pending {
            _dir: dir, manager, ..
        } = row;
        drop(manager);
        let (manager, live, _) = crate::command::updates::tests::restarted(&dir);
        assert!(manager.recover(195).unwrap().owed_records.is_empty());
        let id = zone::ZoneId::new("example-test").unwrap();
        assert!(manager.owed_barrier(&id).is_none());
        assert!(
            matches!(manager.head(&id), Some(Head::At { place, .. }) if place == served.place()),
            "{:?}",
            manager.head(&id)
        );
        let changed = dns_proto::Name::from_text("h0.example.test.").unwrap();
        assert!(
            live.load()
                .zones
                .iter()
                .any(|zone| zone.holds().any(|record| record.name == changed))
        );

        let (row, _) = owing(Kind::Witnessed);
        settled_otherwise(&row);
        CRASH_AFTER.with(|crash| crash.set(Some(TryStep::Stop)));
        assert!(matches!(try_at(&row, 130), Tried::Stopped { .. }));
        assert_eq!(
            row.state(&row.id).map(|(state, _)| state),
            Some(ZoneState::Stopped)
        );
        assert!(row.owed().is_some(), "the entry stays");
    }
}
