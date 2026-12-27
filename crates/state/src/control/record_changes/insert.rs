//! The start of a row of `record_changes`, with its command and its zone.

use std::num::NonZeroU64;

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::{ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use super::super::{
    ControlStore, Ending, Facts, Length, MAX_TEXT, ended, hex, kept_nothing, truncated,
};
use super::audit::{JournalBases, audit_room, current_era, pinned_count};
use super::kinds::{
    AnswerBody, LinePlace, ProblemStatus, RECORD_CHANGE_WINDOW, RecordChange, RecordKey,
    RecordKind, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled,
    RecordsVersion, answers_at, is_caller, is_precondition,
};
use super::stored::stored_between;
use crate::error::StoreError;

/// The request that every row of a record change holds, and the command that it records, of
/// origin `api` by the user `user`.
#[derive(Debug, Clone, Copy)]
pub struct RecordRequest<'a> {
    pub key: RecordKey,
    /// The caller id, which never changes.
    pub caller: &'a str,
    pub fingerprint: [u8; 32],
    /// The field lines of `If-Match` joined with `, `, where the request sent one.
    pub precondition: Option<&'a str>,
    /// The revision of the live snapshot that the change read, from 1.
    pub revision: Revision,
    /// The zone whose journal the change writes, for `command_zones`.
    pub zone: &'a str,
    /// The audit name: the account name, or `uid:<n>` for a peer of the socket.
    pub user: &'a str,
    /// Who asked, by which way, credential and address, for the audit.
    pub by: &'a tadoru_core::Acting,
    /// Whether the row counts against the quotas of its zone and of the server: not for a caller of
    /// the socket or an account with the role `admin`, which count against their own caller
    /// quotas alone. The row keeps it, whatever the role becomes.
    pub counts_shared_quotas: bool,
    pub summary: &'a str,
    /// The route the row comes from, which the row keeps whatever its result.
    pub kind: RecordKind,
}

/// What a start writes a row with: pending before its append, or a result that writes no
/// journal. A pending change has a line that acts, and an unchanged one has none. A zone not held
/// and a refusal carry the problem of their command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordStart {
    Pending {
        place: RecordPlace,
        outcomes: RecordOutcomes,
    },
    Unchanged {
        outcomes: RecordOutcomes,
        version: RecordsVersion,
        body: AnswerBody,
    },
    NotHeld {
        problem: String,
        body: AnswerBody,
    },
    Refused {
        refusal: RecordRefusal,
        status: ProblemStatus,
        problem: String,
        body: AnswerBody,
    },
}

impl RecordStart {
    /// The result of the row that this starts at `now`, and the problem of its command, or why a
    /// row does not keep it: a pending change in which no line acts, or an unchanged one in which
    /// a line acts.
    pub(super) fn split(self, now: i64) -> Result<(RecordResult, Option<String>), &'static str> {
        // A change acts where a line acts. A merge is pending where the engine applied it, which
        // its counts do not show: a note alone acts with nothing added. An unchanged merge adds and
        // removes nothing.
        let acts = |outcomes: &RecordOutcomes| match outcomes.counts() {
            None => outcomes.lines().iter().any(|line| line.acted),
            Some(counts) => counts.added > 0 || counts.removed > 0,
        };
        let pending_acts = |outcomes: &RecordOutcomes| {
            outcomes.counts().is_some() || outcomes.lines().iter().any(|line| line.acted)
        };
        let settled = |body, settled| RecordResult::Settled {
            at: now,
            body,
            settled,
        };
        Ok(match self {
            Self::Pending { place, outcomes } => {
                if !pending_acts(&outcomes) {
                    return Err("pending change in which no line acts");
                }
                (RecordResult::Pending { place, outcomes }, None)
            }
            Self::Unchanged {
                outcomes,
                version,
                body,
            } => {
                if acts(&outcomes) {
                    return Err("unchanged change in which a line acts");
                }
                (
                    settled(body, RecordSettled::Unchanged { outcomes, version }),
                    None,
                )
            }
            Self::NotHeld { problem, body } => {
                (settled(body, RecordSettled::NotHeld), Some(problem))
            }
            Self::Refused {
                refusal,
                status,
                problem,
                body,
            } => (
                settled(body, RecordSettled::Refused { refusal, status }),
                Some(problem),
            ),
        })
    }
}

/// How many command ids a start draws, the first and three more, before it gives up.
const DRAWS: usize = 4;

/// The quotas of record changes in the window, and the bounds of their audit, which config sets.
/// Each is at least 1, so a start past a quota always has a counted row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordLimits {
    /// The journal rows of one caller.
    pub caller_journal: NonZeroU64,
    /// The quiet rows of one caller.
    pub caller_quiet: NonZeroU64,
    /// The journal rows of one zone that count against the shared quotas.
    pub zone_journal: NonZeroU64,
    /// The journal rows of the server that count against the shared quotas.
    pub server_journal: NonZeroU64,
    /// The commands of record changes that the audit holds at most.
    pub audit_rows: NonZeroU64,
    /// The seconds that the audit keeps a command of a record change.
    pub audit_seconds: NonZeroU64,
    /// The pinned commands of record changes of one zone.
    pub zone_pinned: NonZeroU64,
    /// The pinned commands of record changes of the server.
    pub server_pinned: NonZeroU64,
}

/// A quota of [`RecordLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordQuota {
    CallerJournal,
    CallerQuiet,
    ZoneJournal,
    ServerJournal,
}

/// The class of a row for its quotas. A journal row is `applied`, `failed` or `unknown`, and it
/// starts pending. A quiet row is `unchanged`, `not_held` or `refused`. A pending row counts
/// against nothing until it settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordClass {
    Journal,
    Quiet,
}

/// A quota that a start would pass, and the seconds until its oldest counted row leaves the
/// window, or `None` where that window has no end that the ledger can hold. Where several quotas
/// are past, it is the one whose release is latest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordOverQuota {
    pub quota: RecordQuota,
    pub retry_after: Option<u64>,
}

/// What [`ControlStore::start_record_change`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordStarted {
    /// The rows are written, under this command id.
    New(CommandId),
    /// The key has a row that answers now, in its window or pending, so nothing is written. The
    /// route answers it as a repeat.
    Held(Box<RecordChange>),
    /// The start would pass a quota, so nothing is written.
    OverQuota(RecordOverQuota),
    /// The pinned commands of the zone are at their bound, so this journal start is refused, with
    /// nothing written, until a checkpoint folds the journal.
    PinnedZone,
    /// The pinned commands of the server are at their bound, so this journal start is refused,
    /// with nothing written.
    PinnedServer,
    /// The audit is at its bound and too few of its commands can go, so nothing is written.
    /// `retry_after` is the time in seconds until enough commands in the way can go, as the rows
    /// of those that no base pins leave the window, or `None` where no time is known: too few of
    /// them, as where pinned commands are in the way, or more commands to go than a start prunes.
    AuditFull { retry_after: Option<u64> },
}

/// The first bound that a start of a record change meets, in the order of the start: a quota,
/// then, for a journal start, the pinned commands of its zone and of the server, then the room of
/// the audit. A start answers each as the [`RecordStarted`] of the
/// same name, and [`ControlStore::admit_record_change`] gives it before a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordBound {
    OverQuota(RecordOverQuota),
    PinnedZone,
    PinnedServer,
    AuditFull { retry_after: Option<u64> },
}

/// What [`ControlStore::admit_record_change`] found, before a start writes anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordAdmission {
    /// The start would meet no bound and write its rows.
    Admitted,
    /// The key has a row that answers now, so the start would write nothing and answer it as
    /// [`RecordStarted::Held`]. The route answers it as a repeat, and makes no journal.
    Held(Box<RecordChange>),
    /// The start would meet this bound, and write nothing.
    Bound(RecordBound),
}

impl From<RecordBound> for RecordStarted {
    fn from(bound: RecordBound) -> Self {
        match bound {
            RecordBound::OverQuota(over) => Self::OverQuota(over),
            RecordBound::PinnedZone => Self::PinnedZone,
            RecordBound::PinnedServer => Self::PinnedServer,
            RecordBound::AuditFull { retry_after } => Self::AuditFull { retry_after },
        }
    }
}

impl ControlStore {
    /// Start a record change with its command and its zone, in one SQL transaction, as `start`
    /// gives it for the command id that the transaction draws. So the body
    /// of a settled answer names its own command. It writes, in the order that the triggers of
    /// migration 10 ask, the row of `commands`, of origin `api` with no revision at the state that
    /// follows the start, its one row of `command_zones`, and the row of `record_changes`. A
    /// settled start finishes the command at `now`.
    ///
    /// The command id is `records:`, the hex of the key id, `:` and 16 random octets in hex.
    /// The summary, the user and the problem are cut to [`MAX_TEXT`] at a character
    /// boundary, as the excerpt is cut by its type. A caller, a precondition, a revision or a zone
    /// that a row does not keep is refused before the lock, and a start that a row does not keep is
    /// refused with nothing written.
    ///
    /// `start` runs while the store holds its lock and the write transaction, so it must be fast,
    /// and it must not call the store, which it would wait for for ever. It gives a value and
    /// cannot fail: the route builds the body of its answer from the id and what it decided
    /// before, which it bounds before the call.
    ///
    /// The row goes in at the current era (migration 11), with `counts_shared_quotas` of the
    /// request.
    ///
    /// After `start`, the start counts the quotas of `limits` in its transaction, which is the
    /// authority on them, and a start past one is [`RecordStarted::OverQuota`], with nothing
    /// written, the delete of an expired row of its key rolled back too. Then it holds the bounds
    /// of the audit, after the quotas, in the order of the gates of the route: a journal start
    /// whose zone or server is at its bound of pinned commands, by `bases`, is
    /// [`RecordStarted::PinnedZone`] or [`RecordStarted::PinnedServer`], and a start that finds the
    /// audit at its bound prunes the room for its command, or is [`RecordStarted::AuditFull`] where
    /// too few commands can go. `bases` must be the bases that config took under the lock of the
    /// applier, of the revision that the request read, held to the commit; bases of another
    /// revision are refused before the lock.
    ///
    /// A row of the key of the current era that answers at `now` ([`answers_at`]) writes nothing
    /// and comes back as [`RecordStarted::Held`], and `start` is not called. A pending row of an
    /// earlier era stays, and the start is [`StoreError::RecoveryOwed`], because the recovery of
    /// the next start settles it. A settled row of an earlier era answers no more, so it goes as
    /// a row past its window goes. A row whose era is not one that the ledger has had is
    /// [`StoreError::Unreadable`] while it would answer. A row of the key past its window goes
    /// in the same transaction, whether or not it reads, with its row of `commands` where it was
    /// `unchanged`, but for a row of `applied`, `failed` or `unknown` whose command stayed at
    /// `received`: the repair of the next start finds it by its key, so it stays, and the start is
    /// [`StoreError::RecoveryOwed`]. A refusal keeps its command as audit, and so does a zone not held. An id that
    /// `commands` holds is drawn again, three times at most, and then the start is
    /// [`StoreError::IdsTaken`].
    pub fn start_record_change(
        &self,
        request: &RecordRequest<'_>,
        limits: &RecordLimits,
        bases: &JournalBases,
        now: UnixSeconds,
        start: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        let now = now.value();
        if let Some(octets) = super::super::hooks::drawn() {
            return self.start_record_change_drawing(
                request,
                limits,
                bases,
                now,
                &mut || octets,
                start,
            );
        }
        self.start_record_change_drawing(request, limits, bases, now, &mut rand::random, start)
    }

    /// [`ControlStore::start_record_change`] of the command that [`RecordKey::command`] gives for
    /// `drawn`, 16 random octets of the caller. The version of a signed zone names its command
    /// before the row of it is written. An id that `commands` holds is [`StoreError::IdsTaken`].
    pub fn start_record_change_as(
        &self,
        request: &RecordRequest<'_>,
        limits: &RecordLimits,
        bases: &JournalBases,
        now: UnixSeconds,
        drawn: [u8; 16],
        start: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        let now = now.value();
        self.start_record_change_drawing(request, limits, bases, now, &mut || drawn, start)
    }

    /// What a start of `request` of `class` at `now` would meet before it writes, as the start
    /// meets it, with nothing written: [`RecordAdmission::Held`] where the row of the key
    /// answers, [`RecordAdmission::Bound`] with the first bound of `limits` in the start's order,
    /// or [`RecordAdmission::Admitted`]. It runs the start's checks of the request and of
    /// `bases`, its handling of the row of the key, and its bounds, through the same code: the
    /// quotas, for a journal start the pinned commands of the zone and of the server by `bases`,
    /// and the room of the audit. The audit is counted as the start counts it. Where it is at its
    /// bound, the walk prunes up to [`crate::MAX_PRUNE_ROWS`] commands in the transaction, which
    /// rolls back. A key whose row waits for the recovery is [`StoreError::RecoveryOwed`], as at
    /// the start.
    ///
    /// Config runs it under the lock of the applier, at the `now` and with the bases of its
    /// request, before it makes a journal for the change, so a change that the start would not
    /// write makes none: the quotas come before the journal is made. The start stays the authority,
    /// because a writer outside that lock can go in between.
    pub fn admit_record_change(
        &self,
        request: &RecordRequest<'_>,
        class: RecordClass,
        limits: &RecordLimits,
        bases: &JournalBases,
        now: UnixSeconds,
    ) -> Result<RecordAdmission, StoreError> {
        let now = now.value();
        const OPERATION: &str = "admitting a record change";
        revision_of(request, bases)?;
        let failed = |error: rusqlite::Error| StoreError::failed(OPERATION, &error);
        // IMMEDIATE, as the start, so a start on another connection is waited for and then
        // read: the delete of an expired row of the key and the prune of the audit are written
        // here, and rolled back.
        self.queued(Length::Short, |transaction| {
            kept_nothing(transaction, |transaction| {
                let era = current_era(transaction).map_err(failed)?;
                Ok(
                    match clear_key(transaction, request, (era, now), OPERATION)? {
                        Some(held) => RecordAdmission::Held(Box::new(held)),
                        None => first_bound(transaction, request, class, limits, bases, (era, now))
                            .map_err(failed)?
                            .map_or(RecordAdmission::Admitted, RecordAdmission::Bound),
                    },
                )
            })
        })
    }

    /// [`ControlStore::start_record_change`] with the random octets of the command id from
    /// `draw`, so a test draws an id that is taken.
    fn start_record_change_drawing(
        &self,
        request: &RecordRequest<'_>,
        limits: &RecordLimits,
        bases: &JournalBases,
        now: i64,
        draw: &mut dyn FnMut() -> [u8; 16],
        start: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        let revision = revision_of(request, bases)?;
        let failed =
            |error: rusqlite::Error| StoreError::failed("starting a record change", &error);
        // `BEGIN IMMEDIATE`, so a second start of the key waits for the first and reads its row.
        // A start that ends with no row of its own writes nothing: the delete of an expired row of
        // the key and the prune of the audit roll back with it.
        self.queued(Length::Short, |transaction| {
            ended(transaction, |transaction| {
                let key = request.key.octets();
                let era = current_era(transaction).map_err(failed)?;
                if let Some(held) =
                    clear_key(transaction, request, (era, now), "starting a record change")?
                {
                    return Ok(Ending::Undo(RecordStarted::Held(Box::new(held))));
                }
                let mut free = None;
                for _ in 0..DRAWS {
                    let id = request
                        .key
                        .command(draw())
                        .ok_or_else(|| kept_not("command id"))?;
                    let taken: Option<i64> = transaction
                        .query_row(
                            "SELECT 1 FROM commands WHERE id = ?1",
                            [id.as_str()],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(failed)?;
                    if taken.is_none() {
                        free = Some(id);
                        break;
                    }
                }
                let id = free.ok_or(StoreError::IdsTaken { draws: DRAWS })?;
                let (result, problem) = start(&id).split(now).map_err(kept_not)?;
                let class = match result {
                    RecordResult::Pending { .. } => RecordClass::Journal,
                    RecordResult::Settled { .. } => RecordClass::Quiet,
                };
                if let Some(bound) =
                    first_bound(transaction, request, class, limits, bases, (era, now))
                        .map_err(failed)?
                {
                    return Ok(Ending::Undo(bound.into()));
                }
                let columns = Columns::of(&result)?;
                // The effect of the row is of the route of its request, and a line of a file is a line of
                // a merge, as the checks of migration 23 ask.
                if columns.kind.is_some_and(|kind| kind != request.kind)
                    || (columns.list == Some("file"))
                        != (request.kind == RecordKind::Import && columns.list.is_some())
                {
                    return Err(kept_not(
                        "an effect or a line of another route than its request",
                    ));
                }
                let state = match (&result, &problem) {
                    (RecordResult::Pending { .. }, _) => CommandState::Received,
                    (RecordResult::Settled { .. }, None) => CommandState::Activated,
                    (RecordResult::Settled { .. }, Some(_)) => CommandState::Failed,
                };
                let origin = ChangeOrigin::Api {
                    user: truncated(request.user, MAX_TEXT),
                };
                let facts = Facts::of(request.by)?;
                transaction
                    .execute(
                        "INSERT INTO commands
                   (id, origin, actor, summary, state, problem, received_at, finished_at, actor_id,
                    how, credential, client, actor_name)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        params![
                            id.as_str(),
                            origin.label(),
                            origin.actor(),
                            truncated(request.summary, MAX_TEXT),
                            state.label(),
                            problem.map(|problem| truncated(&problem, MAX_TEXT)),
                            now,
                            columns.settled_at,
                            facts.id,
                            facts.how,
                            facts.credential,
                            facts.client,
                            facts.name,
                        ],
                    )
                    .map_err(failed)?;
                transaction
                    .execute(
                        "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                        params![id.as_str(), request.zone],
                    )
                    .map_err(failed)?;
                transaction
                    .execute(
                        "INSERT INTO record_changes
                   (key_id, command, caller, fingerprint, precondition, revision, result,
                    settled_at, journal, sequence, outcomes, serial, version, rule, list, line,
                    excerpt, status, body, counts_shared_quotas, era, kind, added, removed,
                    in_effect, skipped)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
                        params![
                            key.as_slice(),
                            id.as_str(),
                            request.caller,
                            request.fingerprint.as_slice(),
                            request.precondition,
                            revision,
                            columns.result,
                            columns.settled_at,
                            columns.journal,
                            columns.sequence,
                            columns.outcomes,
                            columns.serial,
                            columns.version,
                            columns.rule,
                            columns.list,
                            columns.line,
                            columns.excerpt,
                            columns.status,
                            columns.body,
                            request.counts_shared_quotas,
                            era,
                            request.kind.label(),
                            columns.added,
                            columns.removed,
                            columns.in_effect,
                            columns.skipped,
                        ],
                    )
                    .map_err(failed)?;
                Ok(Ending::Keep(RecordStarted::New(id)))
            })
        })
    }
}

/// The refusal of a request whose `what` a row does not keep.
fn kept_not(what: &str) -> StoreError {
    StoreError::Refused {
        problem: format!("a change of records whose {what} a row does not keep"),
    }
}

/// The revision of `request` as a row keeps it, where its caller, its precondition, its zone and
/// its revision are ones that a row keeps, and `bases` are of the revision that it read. These are
/// the checks of a start before its lock.
fn revision_of(request: &RecordRequest<'_>, bases: &JournalBases) -> Result<i64, StoreError> {
    if !is_caller(request.caller) {
        return Err(kept_not("caller"));
    }
    if request
        .precondition
        .is_some_and(|text| !is_precondition(text))
    {
        return Err(kept_not("If-Match"));
    }
    if request.zone.is_empty() {
        return Err(kept_not("zone"));
    }
    let revision = i64::try_from(request.revision.value())
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or_else(|| kept_not("revision"))?;
    if bases.revision != request.revision {
        return Err(StoreError::Refused {
            problem: "a change of records with the bases of journals of another revision than it \
                      read"
                .to_string(),
        });
    }
    Ok(revision)
}

/// The row of the key of `request` before a start in `era` at `now`, in `transaction`, with a
/// failure of SQL named by `operation`: the row where it answers, so the start writes nothing;
/// [`StoreError::RecoveryOwed`] where it waits for the recovery, a pending row of an earlier era
/// or a settled row whose command stayed at `received`; [`StoreError::Unreadable`] where it would
/// answer with an era that the ledger has not had. Any other row of the key is past its window,
/// or of an earlier era, and goes, with its command where it was `unchanged`, so `None`.
fn clear_key(
    transaction: &rusqlite::Transaction<'_>,
    request: &RecordRequest<'_>,
    (era, now): (i64, i64),
    operation: &'static str,
) -> Result<Option<RecordChange>, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed(operation, &error);
    let key = request.key.octets();
    let found = transaction
        .query_row(
            "SELECT settled_at, CASE WHEN typeof(era) = 'integer' THEN era END
             FROM record_changes WHERE key_id = ?1",
            [key.as_slice()],
            |row| {
                Ok((
                    row.get_ref(0)?.as_i64_or_null(),
                    row.get::<_, Option<i64>>(1)?,
                ))
            },
        )
        .optional()
        .map_err(failed)?;
    let Some((settled, of)) = found else {
        return Ok(None);
    };
    let broken = |problem: &str| StoreError::unreadable("record_changes", hex(&key), problem);
    let settled = settled.map_err(|_| broken("a time of settlement that is no number"))?;
    // The era of the row, where it is an integer that the ledger has had. It is decided after the
    // window: a row that would answer with another is unreadable, and one past its window goes
    // whatever its era.
    let of = of.filter(|of| (1..=era).contains(of));
    match of {
        None if answers_at(settled, now) => {
            return Err(broken("an era that the ledger has not had"));
        }
        Some(of) if of < era && settled.is_none() => {
            return Err(StoreError::RecoveryOwed { key: hex(&key) });
        }
        _ => {}
    }
    if of == Some(era) && answers_at(settled, now) {
        let held = stored_between(transaction, &request.key, now, &mut || {})?;
        return held
            .map(Some)
            .ok_or_else(|| broken("a row that answers and does not read"));
    }
    // A row of `applied`, `failed` or `unknown` whose command stayed at `received` waits for the
    // repair of the next start, which finds it by its key, so it stays.
    let owed: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM record_changes r JOIN commands c
                             ON c.id = CASE WHEN octet_length(r.command) <= 73
                                             AND octet_length(r.result) <= 9
                                             AND r.result IN ('applied', 'failed', 'unknown')
                                            THEN r.command END
                             WHERE r.key_id = ?1 AND c.state = 'received')",
            [key.as_slice()],
            |row| row.get(0),
        )
        .map_err(failed)?;
    if owed {
        return Err(StoreError::RecoveryOwed { key: hex(&key) });
    }
    // The command of an `unchanged` row goes with it. It is read only where it is within its
    // bound, so no value of a damaged row past its window is read. A command past its bound stays
    // as audit.
    let command: Option<String> = transaction
        .query_row(
            "SELECT CASE WHEN octet_length(result) <= 9 AND octet_length(command) <= 73
                          AND result = 'unchanged'
                     THEN command END
             FROM record_changes WHERE key_id = ?1",
            [key.as_slice()],
            |row| row.get(0),
        )
        .map_err(failed)?;
    transaction
        .execute(
            "DELETE FROM record_changes WHERE key_id = ?1",
            [key.as_slice()],
        )
        .map_err(failed)?;
    if let Some(command) = command {
        transaction
            .execute("DELETE FROM commands WHERE id = ?1", [&command])
            .map_err(failed)?;
    }
    Ok(None)
}

/// The first bound of `limits` that a start of `request` of `class` in `era` at `now` meets, as the
/// gates of the route order them: a quota, then for a journal start the pinned commands of the zone
/// and of the server by `bases`, then room in the audit, which a prune makes in `connection`'s
/// transaction, so a refusal, or a caller that rolls back, takes it back.
fn first_bound(
    connection: &rusqlite::Connection,
    request: &RecordRequest<'_>,
    class: RecordClass,
    limits: &RecordLimits,
    bases: &JournalBases,
    (era, now): (i64, i64),
) -> rusqlite::Result<Option<RecordBound>> {
    if let Some(over) = over_quota(connection, request, limits, era, class, now)? {
        return Ok(Some(RecordBound::OverQuota(over)));
    }
    if class == RecordClass::Journal {
        let zone_pinned = limits.zone_pinned.get();
        if pinned_count(connection, Some(request.zone), bases, zone_pinned)? >= zone_pinned {
            return Ok(Some(RecordBound::PinnedZone));
        }
        let server_pinned = limits.server_pinned.get();
        if pinned_count(connection, None, bases, server_pinned)? >= server_pinned {
            return Ok(Some(RecordBound::PinnedServer));
        }
    }
    audit_room(connection, limits, bases, (era, now))
}

/// The journal rows of a caller in an era since a time, and the oldest of them. Each count names
/// its index, so the plan does not turn on what SQLite guesses of a table it has no statistics of.
pub(super) const CALLER_JOURNAL: &str = "SELECT count(*), min(settled_at)
     FROM record_changes INDEXED BY record_changes_caller
     WHERE caller = ?1 AND era = ?2 AND settled_at IS NOT NULL AND settled_at >= ?3
       AND result IN ('applied', 'failed', 'unknown')";

/// The quiet rows of a caller in an era since a time, and the oldest of them.
pub(super) const CALLER_QUIET: &str = "SELECT count(*), min(settled_at)
     FROM record_changes INDEXED BY record_changes_caller
     WHERE caller = ?1 AND era = ?2 AND settled_at IS NOT NULL AND settled_at >= ?3
       AND result IN ('unchanged', 'not_held', 'refused')";

/// The journal rows of a zone that count against the shared quotas, in an era since a time.
pub(super) const ZONE_JOURNAL: &str = "SELECT count(*), min(r.settled_at)
     FROM record_changes r INDEXED BY record_changes_shared
     JOIN command_zones z ON z.command = r.command
     WHERE z.zone = ?1 AND r.era = ?2
       AND NOT (typeof(r.counts_shared_quotas) = 'integer' AND r.counts_shared_quotas = 0)
       AND r.result IN ('applied', 'failed', 'unknown')
       AND r.settled_at IS NOT NULL AND r.settled_at >= ?3";

/// The journal rows of the server that count against the shared quotas, in an era since a time.
pub(super) const SERVER_JOURNAL: &str = "SELECT count(*), min(settled_at)
     FROM record_changes INDEXED BY record_changes_shared
     WHERE era = ?1
       AND NOT (typeof(counts_shared_quotas) = 'integer' AND counts_shared_quotas = 0)
       AND result IN ('applied', 'failed', 'unknown')
       AND settled_at IS NOT NULL AND settled_at >= ?2";

/// The quota of `limits` that a start of `request` of `class` in `era` at `now` would pass, if
/// any: a journal start against the journal quota of its caller and, where it counts against the
/// shared quotas, of its zone and of the server; a quiet start against the quiet quota of its
/// caller alone. Of several, the one released latest.
fn over_quota(
    connection: &rusqlite::Connection,
    request: &RecordRequest<'_>,
    limits: &RecordLimits,
    era: i64,
    class: RecordClass,
    now: i64,
) -> rusqlite::Result<Option<RecordOverQuota>> {
    // The first time of settlement that still answers at `now`, by `answers_at`.
    let first = now
        .checked_sub(RECORD_CHANGE_WINDOW - 1)
        .unwrap_or(i64::MIN);
    let count = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| {
        connection.query_row(sql, parameters, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
        })
    };
    let mut over: Vec<RecordOverQuota> = Vec::new();
    // A limit is at least 1, so a quota past it has a counted row, and its oldest is there.
    let mut check = |quota, limit: NonZeroU64, (rows, oldest): (i64, Option<i64>)| {
        if u64::try_from(rows).unwrap_or(0) >= limit.get() {
            let retry_after = oldest.and_then(|settled| release(settled, now));
            over.push(RecordOverQuota { quota, retry_after });
        }
    };
    match class {
        RecordClass::Journal => {
            let caller = count(CALLER_JOURNAL, &[&request.caller, &era, &first])?;
            check(RecordQuota::CallerJournal, limits.caller_journal, caller);
            if request.counts_shared_quotas {
                let zone = count(ZONE_JOURNAL, &[&request.zone, &era, &first])?;
                check(RecordQuota::ZoneJournal, limits.zone_journal, zone);
                let server = count(SERVER_JOURNAL, &[&era, &first])?;
                check(RecordQuota::ServerJournal, limits.server_journal, server);
            }
        }
        RecordClass::Quiet => {
            let caller = count(CALLER_QUIET, &[&request.caller, &era, &first])?;
            check(RecordQuota::CallerQuiet, limits.caller_quiet, caller);
        }
    }
    // The latest release: none, a window with no end that the ledger holds, is the latest.
    Ok(over
        .into_iter()
        .max_by_key(|over| over.retry_after.map_or(u128::MAX, u128::from)))
}

/// The seconds from `now` until a row settled at `settled` leaves the window, at least 1, or
/// `None` where the end of its window passes the largest time that the ledger holds.
pub(super) fn release(settled: i64, now: i64) -> Option<u64> {
    let end = i128::from(settled) + i128::from(RECORD_CHANGE_WINDOW);
    if end > i128::from(i64::MAX) {
        return None;
    }
    Some(u64::try_from((end - i128::from(now)).max(1)).unwrap_or(u64::MAX))
}

/// The columns of the result of a row, as the table holds them.
#[derive(Debug, Default)]
pub(super) struct Columns {
    pub(super) result: &'static str,
    pub(super) settled_at: Option<i64>,
    pub(super) journal: Option<Vec<u8>>,
    pub(super) sequence: Option<i64>,
    pub(super) outcomes: Option<Vec<u8>>,
    pub(super) serial: Option<u32>,
    pub(super) version: Option<Vec<u8>>,
    pub(super) rule: Option<String>,
    pub(super) list: Option<&'static str>,
    pub(super) line: Option<u32>,
    pub(super) excerpt: Option<String>,
    pub(super) status: Option<u16>,
    pub(super) body: Option<Vec<u8>>,
    /// The kind that the effect names, where the result has one.
    pub(super) kind: Option<RecordKind>,
    pub(super) added: Option<u32>,
    pub(super) removed: Option<u32>,
    pub(super) in_effect: Option<u32>,
    pub(super) skipped: Option<u32>,
}

impl Columns {
    /// The columns of `result`.
    pub(super) fn of(result: &RecordResult) -> Result<Self, StoreError> {
        let mut columns = Columns::default();
        let place = |columns: &mut Columns, place: &RecordPlace| -> Result<(), StoreError> {
            let (journal, sequence) = place.place().row()?;
            (columns.journal, columns.sequence) = (Some(journal.to_vec()), Some(sequence));
            Ok(())
        };
        let count = |columns: &mut Columns, outcomes: &RecordOutcomes| {
            columns.outcomes = outcomes.octets();
            columns.serial = Some(outcomes.serial().value());
            columns.kind = Some(outcomes.kind());
            if let Some(counts) = outcomes.counts() {
                columns.added = Some(counts.added);
                columns.removed = Some(counts.removed);
                columns.in_effect = Some(counts.in_effect);
                columns.skipped = Some(counts.skipped);
            }
        };
        let (at, body, settled) = match result {
            RecordResult::Pending {
                place: at,
                outcomes,
            } => {
                place(&mut columns, at)?;
                count(&mut columns, outcomes);
                columns.result = "pending";
                return Ok(columns);
            }
            RecordResult::Settled { at, body, settled } => (*at, body, settled),
        };
        columns.settled_at = Some(at);
        columns.status = Some(settled.status());
        columns.body = Some(body.as_bytes().to_vec());
        columns.result = match settled {
            RecordSettled::Applied {
                place: at,
                outcomes,
                version,
            } => {
                place(&mut columns, at)?;
                count(&mut columns, outcomes);
                columns.version = version.map(|version| version.octets().to_vec());
                "applied"
            }
            RecordSettled::Unchanged { outcomes, version } => {
                count(&mut columns, outcomes);
                columns.version = Some(version.octets().to_vec());
                "unchanged"
            }
            RecordSettled::NotHeld => "not_held",
            RecordSettled::Refused { refusal, .. } => {
                columns.rule = Some(refusal.rule().to_string());
                if let Some(line) = refusal.line() {
                    (columns.list, columns.line) = match line.place() {
                        LinePlace::List { list, index } => {
                            (Some(list.label()), Some(u32::from(index)))
                        }
                        LinePlace::File { line } => (Some("file"), Some(line)),
                    };
                    columns.excerpt = Some(line.excerpt().as_str().to_string());
                }
                "refused"
            }
            RecordSettled::Failed { place: at, .. } => {
                place(&mut columns, at)?;
                "failed"
            }
            RecordSettled::Unknown { place: at } => {
                place(&mut columns, at)?;
                "unknown"
            }
        };
        Ok(columns)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tadoru_core::{Revision, UnixSeconds};

    use rusqlite::OptionalExtension as _;
    use tadoru_core::CommandId;

    use super::super::super::{ControlStore, JournalPlace, MAX_TEXT};
    use super::super::kinds::{
        AnswerBody, Excerpt, MAX_EXCERPT, ProblemStatus, RECORD_CHANGE_WINDOW, RecordKey,
        RecordList, RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult,
        RecordSettled, RecordsVersion, RefusedLine,
    };
    use super::{RecordRequest, RecordStart, RecordStarted};
    use crate::control::queue_tests::{Release, one_behind_the_other};
    use crate::error::StoreError;

    /// Limits that no test of this module reaches.
    const WIDE: super::super::insert::RecordLimits = super::super::insert::RecordLimits {
        caller_journal: std::num::NonZeroU64::MAX,
        caller_quiet: std::num::NonZeroU64::MAX,
        zone_journal: std::num::NonZeroU64::MAX,
        server_journal: std::num::NonZeroU64::MAX,
        audit_rows: std::num::NonZeroU64::MAX,
        audit_seconds: std::num::NonZeroU64::MAX,
        zone_pinned: std::num::NonZeroU64::MAX,
        server_pinned: std::num::NonZeroU64::MAX,
    };

    /// A request of the key of `octet`, with an `If-Match`.
    fn request(octet: u8) -> RecordRequest<'static> {
        RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "account-1",
            fingerprint: [0x11; 32],
            precondition: Some("\"5f0c\", \"77aa\""),
            revision: Revision::new(4),
            zone: "example-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records example-test: 1 add",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        }
    }

    /// The body of an answer that names its command, as the route builds it.
    fn body(id: &CommandId) -> AnswerBody {
        AnswerBody::new(format!("{{\"command\":\"{}\"}}", id.as_str()).into_bytes()).unwrap()
    }

    fn outcomes(acted: bool) -> RecordOutcomes {
        let line = |list, acted| RecordOutcome { list, acted };
        let lines = vec![
            line(RecordList::Add, false),
            line(RecordList::SetTtl, acted),
        ];
        RecordOutcomes::new(lines, dns_proto::Serial::new(2026102101)).unwrap()
    }

    fn pending() -> RecordStart {
        let place = JournalPlace {
            journal: [7; 16],
            sequence: 3,
        };
        RecordStart::Pending {
            place: RecordPlace::new(place).unwrap(),
            outcomes: outcomes(true),
        }
    }

    fn unchanged(id: &CommandId) -> RecordStart {
        RecordStart::Unchanged {
            outcomes: outcomes(false),
            version: RecordsVersion::new([5; 16]),
            body: body(id),
        }
    }

    fn not_held(id: &CommandId) -> RecordStart {
        RecordStart::NotHeld {
            problem: "no zone has the id example-test".into(),
            body: body(id),
        }
    }

    fn refused(id: &CommandId, excerpt: &str, problem: &str) -> RecordStart {
        let line = RefusedLine::new(RecordList::SetTtl, 999, Excerpt::new(excerpt).unwrap());
        RecordStart::Refused {
            refusal: RecordRefusal::new("lifetime-differs", line).unwrap(),
            status: ProblemStatus::new(422).unwrap(),
            problem: problem.into(),
            body: body(id),
        }
    }

    fn new_id(started: RecordStarted) -> CommandId {
        match started {
            RecordStarted::New(id) => id,
            other => panic!("the start wrote nothing: {other:?}"),
        }
    }

    /// The row of `commands` of `id`: its state, its problem, its revision, its actor, its
    /// summary, when it came and when it finished, and its zones.
    type CommandRow = (
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
        String,
        i64,
        Option<i64>,
        String,
    );

    fn command_row(store: &ControlStore, id: &str) -> Option<CommandRow> {
        store
            .lock_for_tests()
            .query_row(
                "SELECT c.state, c.problem, c.revision, c.actor, c.summary, c.received_at,
                        c.finished_at, coalesce(group_concat(z.zone), '')
                 FROM commands c LEFT JOIN command_zones z ON z.command = c.id
                 WHERE c.id = ?1 GROUP BY c.id",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .unwrap()
    }

    /// How many rows each table of a change holds.
    fn counts(store: &ControlStore) -> [i64; 3] {
        ["commands", "command_zones", "record_changes"].map(|table| {
            store
                .lock_for_tests()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        })
    }

    /// The command of a record change takes no record of what it changed: it is at `received`
    /// after its start, and `set_changes` refuses its id, so the triggers of its row never meet
    /// the write and its `changes` stays empty.
    #[test]
    fn a_record_change_takes_no_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let started = store.start_record_change(
            &request(1),
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(100),
            |_| pending(),
        );
        let id = new_id(started.unwrap());
        assert_eq!(command_row(&store, id.as_str()).unwrap().0, "received");
        let refused = store.set_changes(&id, "files = []\n");
        assert!(
            matches!(refused, Err(StoreError::Refused { .. })),
            "{refused:?}"
        );
        let changes: Option<String> = store
            .lock_for_tests()
            .query_row(
                "SELECT changes FROM commands WHERE id = ?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(changes, None);
    }

    /// Each start writes its command, its zone and its row in one transaction, past every
    /// trigger, and the row reads back as it was written. The state of the command follows the
    /// result, a settled row finishes as it settles, the id names the key, and the body of a
    /// settled answer names the command that the transaction drew.
    #[test]
    fn a_start_writes_its_command_its_zone_and_its_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        type Build = fn(&CommandId) -> RecordStart;
        let cases: [(u8, Build, &str, Option<&str>); 4] = [
            (1, |_| pending(), "received", None),
            (2, unchanged, "activated", None),
            (
                3,
                not_held,
                "failed",
                Some("no zone has the id example-test"),
            ),
            (
                4,
                |id| refused(id, "www. IN A 192.0.2.1", "another lifetime"),
                "failed",
                Some("another lifetime"),
            ),
        ];
        for (octet, build, state, problem) in cases {
            let request = request(octet);
            let mut built = None;
            let started = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(100),
                |id| {
                    let start = build(id);
                    built = Some(start.clone());
                    start
                },
            );
            let id = new_id(started.unwrap());
            let prefix = format!("records:{}:", format!("{octet:02x}").repeat(16));
            assert!(id.as_str().starts_with(&prefix), "{id:?}");
            assert_eq!(id.as_str().len(), 73);
            let finished = (state != "received").then_some(100);
            let row = (
                state.to_string(),
                problem.map(str::to_string),
                None,
                Some("operator".into()),
                request.summary.to_string(),
                100,
                finished,
                "example-test".into(),
            );
            assert_eq!(command_row(&store, id.as_str()), Some(row), "{state}");
            let read = store
                .stored_record_change(&request.key, UnixSeconds::new(100))
                .unwrap()
                .unwrap();
            assert_eq!(read.command(), &id);
            assert_eq!(read.precondition(), request.precondition);
            assert_eq!(
                read.result(),
                &built.unwrap().split(100).unwrap().0,
                "{state}"
            );
            if let RecordResult::Settled { body: stored, .. } = read.result() {
                assert_eq!(stored, &body(&id), "{state}");
            }
        }
    }

    /// The problem, the summary and the user are cut at the last character boundary at or before
    /// [`MAX_TEXT`], so a character of two octets at the bound goes whole, and the excerpt is cut
    /// by its type. A request that a row does not keep, a pending change in which no line acts and
    /// an unchanged one in which a line acts are each refused, with nothing written.
    #[test]
    fn texts_are_cut_and_a_refused_start_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let long = |octet: &str| format!("{}é", octet.repeat(MAX_TEXT - 1));
        let (user, summary, problem) = (long("u"), long("s"), long("p"));
        let excerpt = format!("{}é", "a".repeat(MAX_EXCERPT - 1));
        let cut = RecordRequest {
            user: &user,
            by: crate::control::tests::tester(),
            summary: &summary,
            ..request(1)
        };
        let started = store.start_record_change(
            &cut,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(100),
            |id| refused(id, &excerpt, &problem),
        );
        let id = new_id(started.unwrap());
        let (_, problem, _, actor, summary, ..) = command_row(&store, id.as_str()).unwrap();
        assert_eq!(problem.unwrap(), "p".repeat(MAX_TEXT - 1));
        assert_eq!(actor.unwrap(), "u".repeat(MAX_TEXT - 1));
        assert_eq!(summary, "s".repeat(MAX_TEXT - 1));
        let read = store
            .stored_record_change(&cut.key, UnixSeconds::new(100))
            .unwrap()
            .unwrap();
        let RecordResult::Settled {
            settled: RecordSettled::Refused { refusal, .. },
            ..
        } = read.result()
        else {
            panic!("{:?}", read.result())
        };
        let cut = refusal.line().unwrap().excerpt().as_str();
        assert_eq!(cut, "a".repeat(MAX_EXCERPT - 1));

        let before = counts(&store);
        let broken = [
            RecordRequest {
                caller: "",
                ..request(2)
            },
            RecordRequest {
                precondition: Some(" \"a\""),
                ..request(2)
            },
            RecordRequest {
                revision: Revision::new(0),
                ..request(2)
            },
            RecordRequest {
                zone: "",
                ..request(2)
            },
        ];
        for request in broken {
            let refused = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(100),
                unchanged,
            );
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }
        let in_effect = || RecordStart::Pending {
            place: RecordPlace::new(JournalPlace {
                journal: [7; 16],
                sequence: 3,
            })
            .unwrap(),
            outcomes: outcomes(false),
        };
        let acting = |id: &CommandId| RecordStart::Unchanged {
            outcomes: outcomes(true),
            version: RecordsVersion::new([5; 16]),
            body: body(id),
        };
        type Build<'a> = &'a dyn Fn(&CommandId) -> RecordStart;
        let starts: [Build<'_>; 2] = [&|_| in_effect(), &acting];
        for start in starts {
            let refused = store.start_record_change(
                &request(2),
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(100),
                start,
            );
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }
        assert_eq!(counts(&store), before);
    }

    /// A row of the key that answers is held, the start writes nothing and builds no start. Past
    /// the window, the start replaces the row, with its command where it was `unchanged`, and a
    /// refusal and a zone not held keep their command as audit. A pending row has no end. The
    /// window has its end at the largest time that the ledger holds, and past it none. A row that
    /// does not read is unreadable while it answers, and replaced past its window, though its
    /// result is not even UTF-8.
    #[test]
    fn a_key_in_its_window_is_held_and_a_key_past_it_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let end = 100 + RECORD_CHANGE_WINDOW;
        type Build = fn(&CommandId) -> RecordStart;
        let builds: [(u8, Build, bool); 3] = [
            (1, unchanged, false),
            (2, |id| refused(id, "a line", "x"), true),
            (3, not_held, true),
        ];
        for (octet, build, kept) in builds {
            let request = request(octet);
            let first = new_id(
                store
                    .start_record_change(
                        &request,
                        &WIDE,
                        &crate::JournalBases::new(Revision::new(4)),
                        UnixSeconds::new(100),
                        build,
                    )
                    .unwrap(),
            );
            let before = counts(&store);
            let mut called = false;
            let held = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(end - 1),
                |_| {
                    called = true;
                    pending()
                },
            );
            assert!(
                matches!(&held, Ok(RecordStarted::Held(row)) if row.command() == &first),
                "{held:?}"
            );
            assert!(!called, "a held key builds no start");
            assert_eq!(counts(&store), before, "a held key writes nothing");
            let second = new_id(
                store
                    .start_record_change(
                        &request,
                        &WIDE,
                        &crate::JournalBases::new(Revision::new(4)),
                        UnixSeconds::new(end),
                        |_| pending(),
                    )
                    .unwrap(),
            );
            assert_ne!(second, first);
            let row = store
                .stored_record_change(&request.key, UnixSeconds::new(end))
                .unwrap()
                .unwrap();
            assert_eq!(row.command(), &second);
            let audit = command_row(&store, first.as_str());
            assert_eq!(audit.is_some(), kept, "{audit:?}");
        }
        let pending_request = request(4);
        let first = new_id(
            store
                .start_record_change(
                    &pending_request,
                    &WIDE,
                    &crate::JournalBases::new(Revision::new(4)),
                    UnixSeconds::new(100),
                    |_| pending(),
                )
                .unwrap(),
        );
        let later = 100 + 10 * RECORD_CHANGE_WINDOW;
        let held = store.start_record_change(
            &pending_request,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(later),
            unchanged,
        );
        assert!(matches!(held, Ok(RecordStarted::Held(row)) if row.command() == &first));

        // At the end of the range of the time: a window that ends at the largest time is past
        // there, and one whose end passes it answers.
        for (octet, settled, answers) in [
            (5, i64::MAX - RECORD_CHANGE_WINDOW, false),
            (6, i64::MAX - RECORD_CHANGE_WINDOW + 1, true),
        ] {
            let request = request(octet);
            new_id(
                store
                    .start_record_change(
                        &request,
                        &WIDE,
                        &crate::JournalBases::new(Revision::new(4)),
                        UnixSeconds::new(settled),
                        unchanged,
                    )
                    .unwrap(),
            );
            let again = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(i64::MAX),
                unchanged,
            );
            assert_eq!(
                matches!(again, Ok(RecordStarted::Held(_))),
                answers,
                "{settled}"
            );
        }

        // A row that does not read: a status that its result does not have, and a result that is
        // not UTF-8.
        let broken = request(7);
        new_id(
            store
                .start_record_change(
                    &broken,
                    &WIDE,
                    &crate::JournalBases::new(Revision::new(4)),
                    UnixSeconds::new(100),
                    unchanged,
                )
                .unwrap(),
        );
        let unreadable = request(8);
        new_id(
            store
                .start_record_change(
                    &unreadable,
                    &WIDE,
                    &crate::JournalBases::new(Revision::new(4)),
                    UnixSeconds::new(100),
                    unchanged,
                )
                .unwrap(),
        );
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 DROP TRIGGER record_change_settles_once;
                 UPDATE record_changes SET status = 201 WHERE key_id = x'{}';
                 UPDATE record_changes SET result = CAST(x'ff' AS TEXT) WHERE key_id = x'{}';",
                "07".repeat(16),
                "08".repeat(16),
            ))
            .unwrap();
        for request in [broken, unreadable] {
            let unread = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(end - 1),
                |_| pending(),
            );
            assert!(
                matches!(unread, Err(StoreError::Unreadable { .. })),
                "{unread:?}"
            );
            let replaced = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(end),
                |_| pending(),
            );
            assert!(
                matches!(replaced, Ok(RecordStarted::New(_))),
                "{replaced:?}"
            );
        }
    }

    /// An id that `commands` holds is drawn again in the same transaction, and the body of the
    /// answer names the id that the start drew last. Where every draw is taken, the start writes
    /// nothing.
    #[test]
    fn a_taken_command_id_is_drawn_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let take = |id: &CommandId| {
            store
                .lock_for_tests()
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES (?1, 'api', 'taken', 'activated', 1)",
                    [id.as_str()],
                )
                .unwrap()
        };
        let request = request(1);
        take(&request.key.command([0xaa; 16]).unwrap());
        let mut draws = [[0xaa; 16], [0xbb; 16]].into_iter();
        let mut draw = || draws.next().unwrap();
        let started = store.start_record_change_drawing(
            &request,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            100,
            &mut draw,
            unchanged,
        );
        let id = new_id(started.unwrap());
        let drawn = request.key.command([0xbb; 16]).unwrap();
        assert_eq!(id, drawn);
        let read = store
            .stored_record_change(&request.key, UnixSeconds::new(100))
            .unwrap()
            .unwrap();
        let RecordResult::Settled { body: stored, .. } = read.result() else {
            panic!("{:?}", read.result())
        };
        assert_eq!(stored.as_bytes(), body(&drawn).as_bytes());

        let request = RecordRequest {
            key: RecordKey::new([2; 16]),
            ..request
        };
        take(&request.key.command([0xcc; 16]).unwrap());
        let before = counts(&store);
        let mut same = || [0xcc; 16];
        let refused = store.start_record_change_drawing(
            &request,
            &WIDE,
            &crate::JournalBases::new(Revision::new(4)),
            100,
            &mut same,
            unchanged,
        );
        assert!(
            matches!(refused, Err(StoreError::IdsTaken { draws: 4 })),
            "{refused:?}"
        );
        assert_eq!(counts(&store), before);

        // A caller that drew the id itself gets no other one.
        let start_as = |drawn| {
            let bases = crate::JournalBases::new(Revision::new(4));
            let at = UnixSeconds::new(100);
            store.start_record_change_as(&request, &WIDE, &bases, at, drawn, unchanged)
        };
        let refused = start_as([0xcc; 16]);
        assert!(
            matches!(refused, Err(StoreError::IdsTaken { .. })),
            "{refused:?}"
        );
        assert_eq!(counts(&store), before);
        let id = new_id(start_as([0xdd; 16]).unwrap());
        assert_eq!(id, request.key.command([0xdd; 16]).unwrap());
    }

    /// Every row of the three tables of a change, each column quoted, in a fixed order.
    fn rows(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut found = Vec::new();
        for query in [
            "SELECT quote(id) || quote(state) || quote(problem) || quote(summary) FROM commands
             ORDER BY id",
            "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
            "SELECT quote(key_id) || quote(command) || quote(result) || quote(body)
             FROM record_changes ORDER BY key_id",
        ] {
            let mut statement = connection.prepare(query).unwrap();
            found.extend(
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        found
    }

    /// Two stores on one file start one key. While the first holds its transaction, the second
    /// waits for it in the write queue of the process. Once the first commits, the second begins,
    /// finds its row and holds the key, and the rows are those of the first.
    #[test]
    fn a_second_store_waits_for_the_first_and_holds_the_key() {
        two_stores_start_one_key(false);
    }

    /// [`a_second_store_waits_for_the_first_and_holds_the_key`], where the first holds past the
    /// deadline of the second: the second fails in the write queue and writes nothing. It runs
    /// alone, as it holds the write queue of the process for seconds.
    #[test]
    fn a_second_store_behind_the_first_past_its_deadline_writes_nothing() {
        if !crate::control::queue_tests::alone(
            "control::record_changes::insert::tests::a_second_store_behind_the_first_past_its_deadline_writes_nothing",
        ) {
            return;
        }
        two_stores_start_one_key(true);
    }

    /// The body of the two tests of two stores that start one key, where the second gives up
    /// while the first holds where `give_up` says so.
    fn two_stores_start_one_key(give_up: bool) {
        let dir = tempfile::tempdir().unwrap();
        let first = crate::state_file::testing::control(dir.path()).unwrap();
        let second = crate::state_file::testing::control(dir.path()).unwrap();
        let before = rows(&second);
        let request = request(1);
        let (first, second) = (&first, &second);
        let release = match give_up {
            true => Release::OnceTheSecondEnds,
            false => Release::OnceTheSecondWaits,
        };
        let pair = one_behind_the_other(
            release,
            move |hold| {
                first.start_record_change(
                    &request,
                    &WIDE,
                    &crate::JournalBases::new(Revision::new(4)),
                    UnixSeconds::new(100),
                    |id| {
                        hold();
                        unchanged(id)
                    },
                )
            },
            move || {
                second.start_record_change(
                    &request,
                    &WIDE,
                    &crate::JournalBases::new(Revision::new(4)),
                    UnixSeconds::new(100),
                    |_| pending(),
                )
            },
        );
        let (first_id, held) = match give_up {
            true => {
                assert_eq!(pair.began, None, "the second never began");
                (pair.first, pair.second)
            }
            false => pair.in_order(),
        };
        let first_id = new_id(first_id.unwrap());
        let after = rows(second);
        assert!(before.is_empty());
        assert_eq!(after.len(), 3, "{after:?}");
        assert!(
            after.iter().all(|row| row.contains(first_id.as_str())),
            "{after:?}"
        );
        if give_up {
            let refused = held.unwrap_err().to_string();
            assert!(refused.contains("in the write queue"), "{refused}");
        } else {
            let held_first =
                matches!(&held, Ok(RecordStarted::Held(row)) if row.command() == &first_id);
            assert!(held_first, "{held:?}");
        }
    }

    /// An expired row is replaced without a value of it being read but its key, its command where
    /// it is within its bound, and its result: under a connection that takes no value past 1,000
    /// octets, a row with a body of 5,000 is replaced, and its `unchanged` command goes. A row
    /// whose command passes its bound is replaced too, and that command stays as audit.
    #[test]
    fn an_expired_row_that_breaks_its_bounds_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let long_command = format!("records:{}:{}", "02".repeat(16), "a".repeat(60));
        let written = [
            (
                1,
                request(1)
                    .key
                    .command([0xab; 16])
                    .unwrap()
                    .as_str()
                    .to_string(),
                vec![b'b'; 5000],
            ),
            (2, long_command.clone(), b"{}".to_vec()),
        ];
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            for (octet, command, body) in &written {
                connection
                    .execute(
                        "INSERT INTO commands (id, origin, actor, summary, state, received_at,
                                               finished_at)
                         VALUES (?1, 'api', 'operator', 'old', 'activated', 1, 1)",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        "INSERT INTO command_zones VALUES (?1, 'example-test')",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        &format!(
                            "INSERT INTO record_changes (key_id, command, caller, fingerprint,
                               revision, result, settled_at, outcomes, serial, version, status,
                               body)
                             VALUES (x'{}', ?1, 'account-1', x'{}', 4, 'unchanged', 1, x'00', 1,
                                     x'{}', 200, ?2)",
                            format!("{octet:02x}").repeat(16),
                            "11".repeat(32),
                            "05".repeat(16)
                        ),
                        rusqlite::params![command, body],
                    )
                    .unwrap();
            }
            connection
                .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
                .unwrap();
        }
        let end = 1 + RECORD_CHANGE_WINDOW;
        for (octet, command, _) in &written {
            let replaced = store.start_record_change(
                &request(*octet),
                &WIDE,
                &crate::JournalBases::new(Revision::new(4)),
                UnixSeconds::new(end),
                |_| pending(),
            );
            assert!(
                matches!(replaced, Ok(RecordStarted::New(_))),
                "{replaced:?}"
            );
            let kept = command_row(&store, command).is_some();
            assert_eq!(kept, *octet == 2, "{command}");
        }
    }
}
