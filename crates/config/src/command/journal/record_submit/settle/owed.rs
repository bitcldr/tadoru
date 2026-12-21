//! The try of an owed result of a change of records: a settlement that this process decided and the
//! ledger did not take is written again, where the zone owes it, before a writer of its journal
//! goes on. Each writer calls it.

use tadoru_core::Revision;
use tadoru_core::UnixSeconds;
use tadoru_core::{CommandId, CommandState};

use super::super::ConfigManager;
use super::{Head, OwedKind, OwedResult, stop_reason};
use crate::command::Owed;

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
    /// could not tell, the hold of every zone, or an append that did not settle. The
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
    /// The zone is a secondary zone, which keeps no journal, and no try ran. The answer lasts as
    /// long as the kind: a change of records is refused and the refusal kept under its key, an
    /// update and the record of an ACME challenge are REFUSED, and the sweep and a move of the
    /// serial pass the zone over.
    Kind { reason: String },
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
    pub(in crate::command) static TRIED_UNDER_LOCK: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
    /// What a test runs once in a try of a change with no version known, after its first read of
    /// the row and before the settlement.
    pub(super) static AFTER_ROW_READ: std::cell::RefCell<Option<super::super::BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
    /// What a test runs once in a try of a change with no version known, after the version and
    /// before the ledger, with the turn of the gate that the try holds.
    pub(super) static AFTER_TRY_VERSION: std::cell::RefCell<Option<crate::command::applying::TurnHook>> =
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
    /// The ledger holds the settlement, now or from before, or a prune of the audit took it.
    Done,
    /// The ledger holds something else, as the reason says.
    Disagrees(String),
    /// The ledger did not answer twice.
    Unsure,
}

impl crate::command::Locked<'_> {
    /// Try the result that zone `id` owes, under the lock of the applier, right after the lock and
    /// before any read of the zone. A settlement that this process decided
    /// is written again: `clock` gives its time, sampled once and only here. Where the ledger
    /// takes it, the head goes back to the change where it is still the head that the failure
    /// left under the revision that runs, and the entry goes last. Where the ledger disagrees, the
    /// zone stops first, and then the entry goes. A row that a start left and an append that did
    /// not settle are not tried here, and neither is the zone's own result while an entry holds
    /// every zone: that entry holds its head too.
    ///
    /// A change served with no version known gets its version first, from the files of the revision
    /// of its row and at the head that the try would put back, with no head set. Where the revision
    /// that runs is another, or the zone is stopped, the version is not known, and the result stays
    /// owed with no call of the ledger and no read of the clock. The row of the key is then read
    /// and compared, the clock is read, and the settlement `applied` is built from the outcomes of
    /// the row that the ledger holds.
    ///
    /// A result of a zone that no longer holds the journal of the result, because a generation
    /// deleted the zone, made it again, or serves it at its files, settles the ledger alone: no
    /// head goes back, no zone stops, and the entry goes, so it holds no zone made again. A
    /// disagreement of such a result is logged.
    pub(in crate::command) fn try_owed(&self, id: &zone::ZoneId, clock: &dyn Fn() -> i64) -> Tried {
        #[cfg(test)]
        TRIED_UNDER_LOCK.with(|under| under.set(Some(self.applier.held_for_tests())));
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
                    after(*self);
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
            self.control.settle_record_change(
                &result.key,
                &result.command,
                UnixSeconds::new(now),
                |_| ledger.clone(),
            )
        };
        let found = match self.found(result, call()) {
            Found::Unsure => self.found(result, call()),
            found => found,
        };
        self.tried(id, result, gone, found)
    }
}

impl crate::command::Locked<'_> {
    /// The barrier of a writer of the journal of zone `id`, right after it takes the lock of the
    /// applier and before any read: the try of what the zone owes, with `clock` read
    /// only where a settlement is tried. A secondary zone and a catalog zone keep no journal, so
    /// the barrier of each is [`Barrier::Kind`] before any try: an update, a change of records,
    /// the record of a challenge, the expiry sweep and a move of its serial each write nothing.
    /// Where its kind
    /// cannot be read, the barrier is closed as for a stopped zone.
    pub(in crate::command) fn tried_barrier(
        &self,
        id: &zone::ZoneId,
        clock: &dyn Fn() -> i64,
    ) -> Barrier {
        match self.journalless(id) {
            Ok(None) => {}
            Ok(Some(kind)) => {
                return Barrier::Kind {
                    reason: kind.reason(id),
                };
            }
            Err(error) => {
                return Barrier::Stopped {
                    reason: error.to_string(),
                };
            }
        }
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
}

impl crate::command::Locked<'_> {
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
}

impl crate::command::Locked<'_> {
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
                    // generation that ran since, where everything agrees.
                    self.reconcile_waiting_head(id, &result.command, result.restore());
                }
                #[cfg(test)]
                if crashes_after(TryStep::Head) {
                    return Tried::Settled;
                }
                self.forget_owed(id, &result.command);
                // A move of the serial that waited for this result wakes, where its candidate still
                // stands.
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
}

impl ConfigManager {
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
}

impl crate::command::Locked<'_> {
    /// The version of the records of zone `id` were its head `head`, as the view of the zones as
    /// they stand now gives it, with no head set and no view stored. `None` where the revision
    /// that runs is not the one of `head`, so the files of that revision are not the files that
    /// run, or the view gives none.
    fn version_at(&self, id: &zone::ZoneId, head: Head) -> Option<String> {
        self.built_view()?.records_version_at(id, head)
    }
}

impl ConfigManager {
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
        let settled = self.control.settle_record_change(
            &result.key,
            &result.command,
            UnixSeconds::new(at),
            |row| state::RecordSettlement::Applied {
                version: version.map(|(_, octets)| octets),
                body: outcomes_of(row).and_then(body_of).unwrap_or(read_body),
            },
        );
        self.found(result, settled)
    }

    /// What the answer `settled` of the ledger to the settlement of `result` says. A key with no
    /// row of the command is a settlement that the audit took where the command row is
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
    /// head itself), and the revision that runs is the revision of the row.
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
        if left && running == Some(Revision::new(revision)) {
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

    /// Drop the head of each zone that owes a decided result or a change with no version known and
    /// that a generation names served at its files (`at_files`): the generation replayed no journal
    /// of it, and this process holds it not stopped, as after a rollback, or a delete and a create
    /// of the zone in one generation. The zone then holds no head of the journal of the result, so
    /// its try settles the ledger alone, and no `Unsettled` head is left behind. A zone held
    /// stopped keeps its head, and so does an append that did not settle. A zone that the
    /// generation no longer holds lost its head already.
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
mod book_tests;
#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
