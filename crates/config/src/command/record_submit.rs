//! The way of a change of records through the API into the applier, in steps 1 to 17: the repeat of
//! a key, the gates of the zone, the plan of the change, its room and its checks across files, the
//! admission of its row against the quotas and the bounds of the audit, the refusals of the append
//! that are known before the rows, the answers that the key keeps, and the landing of a change that
//! acts (steps 13 to 17, `settle.rs`): its journal, its pending row, its append, its publish and
//! its settlement.
//!
//! The steps under the lock of the applier, which the comments of these files name by number:
//!
//! 1. The try of each result that the zone owes, before any read of the snapshot.
//! 2. The check that the request is still wanted.
//! 3. The repeat lookup by the key id.
//! 4. The answer where no configuration is published.
//! 5. A zone that this server does not hold, or that is no primary in one file.
//! 6. The gates of the zone, in this order: off, frozen, stopped, an unsettled head, an `If-Match`
//!    of another version, a listed zone, and the steps of its journal.
//! 7. The check that the request is still wanted, again, as the reads of step 6 can take long.
//! 8. The planner and the engine. An empty change stores its row at once.
//! 9. The cap of the change, which the engine holds: `change-too-large`.
//! 10. The room for the checkpoint, then the checks across files.
//! 11. The quota of the caller of rows that wrote nothing, before each stored answer of steps 5
//!     to 10.
//! 12. The quotas of rows that write a journal and the bound of the audit, before the journal is
//!     made.
//! 13. The journal, made where the zone has none.
//! 14. The pending row.
//! 15. The append.
//! 16. The publish, the head and the notes.
//! 17. The settlement, and the version after the change.

use std::num::NonZeroU64;

use dns_proto::Serial;
use tadoru_core::CommandId;

#[cfg(test)]
mod crashes;
#[cfg(test)]
mod imports;
mod settle;

pub(in crate::command) use settle::Barrier;
#[cfg(test)]
pub(in crate::command) use settle::LEDGER_FAILS;

pub(in crate::command) use settle::OwedResult;
pub(in crate::command) use settle::settled_words;
#[cfg(test)]
pub(in crate::command) use settle::{CRASH_AFTER, FAULT, Fault, LandStep};

use super::ConfigManager;
use super::record_answer::{self, Repeat, Stored};
use super::record_change::{self, QuotaScope, RecordSubmission, RecordWork};
use super::updates::{Head, Writing};

/// `count` as a quota, where it is at least 1.
const fn quota(count: u64) -> NonZeroU64 {
    match NonZeroU64::new(count) {
        Some(count) => count,
        None => NonZeroU64::MIN,
    }
}

/// The quotas and the bounds of the audit: rows in the window of 24 hours; an audit of 200,000
/// commands at most, each kept 90 days; and 5,000 pinned commands for each zone and 50,000 for the
/// server.
pub const RECORD_LIMITS: state::RecordLimits = state::RecordLimits {
    caller_journal: quota(2_000),
    caller_quiet: quota(5_000),
    zone_journal: quota(5_000),
    server_journal: quota(20_000),
    audit_rows: quota(200_000),
    audit_seconds: quota(90 * 24 * 60 * 60),
    zone_pinned: quota(5_000),
    server_pinned: quota(50_000),
};

/// How long a change waits where a bound of the audit holds it, in seconds: one tick of the
/// checkpoints, which fold the journals.
pub const AUDIT_RETRY: u64 = 60;

/// A bound of the audit that a start met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditBound {
    /// The pinned commands of the zone.
    Zone,
    /// The pinned commands of the server.
    Server,
    /// The audit is full, with the seconds until enough of it can go, where they are known.
    Full(Option<u64>),
}

/// The answer of a bound of the audit, which stores nothing: `503` `audit-full`. It carries
/// `Retry-After` of one tick for the pinned bounds, and for a full audit a time that the start
/// gives where it knows one.
fn audit_full(bound: AuditBound, zone: &zone::ZoneId) -> RecordChangeAnswer {
    let (detail, retry_after) = match bound {
        AuditBound::Zone => (
            format!(
                "the changes of records of zone {zone} that a reading still needs are at their \
                 bound, until a checkpoint folds its journal"
            ),
            Some(AUDIT_RETRY),
        ),
        AuditBound::Server => (
            String::from(
                "the changes of records of this server that a reading still needs are at their \
                 bound, until checkpoints fold the journals",
            ),
            Some(AUDIT_RETRY),
        ),
        AuditBound::Full(retry_after) => (
            String::from("the audit of the changes of records is full, and too few of it can go"),
            retry_after,
        ),
    };
    RecordChangeAnswer::Again {
        status: 503,
        rule: Some("audit-full"),
        detail,
        retry_after,
        command: None,
    }
}

/// The span of `zone` from `base` on, through `through` where a cut replaced the journal, as
/// `state` takes it. The one place that makes a span: a span that `state` refuses is a defect of
/// this build, a `500` that stores nothing, and never a span left out, which would pin nothing.
fn span(
    zone: &zone::ZoneId,
    base: u64,
    through: Option<u64>,
) -> Result<state::JournalSpan, RecordChangeAnswer> {
    state::JournalSpan::new(zone.as_str(), base, through).ok_or_else(|| {
        RecordChangeAnswer::Internal {
            rule: "internal",
            detail: format!(
                "the span of zone {zone} from {base} through {through:?} is no span that the \
                 store takes"
            ),
        }
    })
}
/// How long a change waits where the set past the room waits for checkpoints, in seconds: one tick
/// of the checkpoints.
pub const ROOM_RETRY: u64 = 60;

/// The request of a start of `submission` under the revision `revision`, with the summary
/// `summary` of its command row, as every start and the admission read it.
fn request_of<'a>(
    submission: &'a RecordSubmission,
    revision: u64,
    summary: &'a str,
) -> state::RecordRequest<'a> {
    let change = submission.change();
    state::RecordRequest {
        key: submission.key(),
        caller: change.caller().as_str(),
        fingerprint: change.fingerprint(),
        precondition: submission.precondition().map(|text| text.as_str()),
        revision,
        zone: change.zone().as_str(),
        user: submission.user(),
        counts_shared_quotas: matches!(submission.scope(), QuotaScope::Shared),
        kind: change.kind(),
        summary,
    }
}

/// The answer of a start past a quota: `429` `over-quota`, with the time until its oldest row
/// leaves the window, which stores nothing.
fn over_quota(over: state::RecordOverQuota) -> RecordChangeAnswer {
    RecordChangeAnswer::Again {
        status: 429,
        rule: Some("over-quota"),
        detail: format!(
            "the quota of {} is full in the window of 24 hours",
            quota_words(over.quota)
        ),
        retry_after: over.retry_after,
        command: None,
    }
}

/// The answer of a bound that the admission of zone `zone` meets, as the start answers it.
fn bound_answer(bound: state::RecordBound, zone: &zone::ZoneId) -> RecordChangeAnswer {
    match bound {
        state::RecordBound::OverQuota(over) => over_quota(over),
        state::RecordBound::PinnedZone => audit_full(AuditBound::Zone, zone),
        state::RecordBound::PinnedServer => audit_full(AuditBound::Server, zone),
        state::RecordBound::AuditFull { retry_after } => {
            audit_full(AuditBound::Full(retry_after), zone)
        }
    }
}

/// Whether the append of `change` at the next sequence `next` of its journal, with the serials
/// `serials`, at `now`, can be written, before any row: the journal takes no sequence past the
/// largest that the ledger keeps, and the frame must write. Either is a defect of this build,
/// because the engine caps the change first, so it is a `500` that stores nothing. The frame takes
/// a stand-in of the digest of its command, of the same length.
fn frame_fits(
    next: Option<u64>,
    serials: (Serial, Serial),
    now: i64,
    change: &zone::Change,
) -> Result<(), RecordChangeAnswer> {
    let internal = |detail: String| RecordChangeAnswer::Internal {
        rule: "internal",
        detail,
    };
    let Some(sequence) = next.filter(|sequence| i64::try_from(*sequence).is_ok()) else {
        return Err(internal(String::from(
            "the journal is at the highest sequence that the ledger keeps",
        )));
    };
    let time = u64::try_from(now).unwrap_or(0);
    let frame = zone::journal::Transaction::change(sequence, serials, time, [0; 16], change)
        .map_err(|error| internal(format!("the frame of the change does not write: {error}")))?;
    frame
        .write(&mut Vec::new())
        .map(|_| ())
        .map_err(|error| internal(format!("the frame of the change does not write: {error}")))
}

/// What a change of records came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordChangeOutcome {
    Answered(RecordChangeAnswer),
    /// The request was no longer wanted at step 2 or 7: no row, no append.
    Abandoned,
}

/// The answer to a change of records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordChangeAnswer {
    /// The answer that the row of the key keeps, as it keeps it.
    Stored(Stored),
    /// `422` `key-reused`, which stores nothing: the key names another request.
    KeyReused { command: CommandId, body: Vec<u8> },
    /// `503` or `429`, which stores nothing: send it again, after `retry_after` seconds where it
    /// says. `command` names a request that still runs under the key.
    Again {
        status: u16,
        rule: Option<&'static str>,
        detail: String,
        retry_after: Option<u64>,
        command: Option<CommandId>,
    },
    /// `500`, which stores nothing and names no row: `row-unread`, `key-collision`, or a step
    /// that this build does not hold yet.
    Internal { rule: &'static str, detail: String },
}

impl RecordChangeAnswer {
    fn again(detail: impl Into<String>) -> Self {
        Self::Again {
            status: 503,
            rule: None,
            detail: detail.into(),
            retry_after: None,
            command: None,
        }
    }
}

/// The answer that a repeat gives under the lock, or `None` for a request that goes on.
fn answer_of(repeat: Repeat) -> Option<RecordChangeAnswer> {
    match repeat {
        Repeat::New => None,
        Repeat::Settled(stored) => Some(RecordChangeAnswer::Stored(stored)),
        Repeat::Pending(command) => Some(RecordChangeAnswer::Again {
            status: 503,
            rule: Some("unsettled"),
            detail: format!("the request {command} under this key has not settled yet"),
            retry_after: None,
            command: Some(command),
        }),
        Repeat::Reused { command, first } => {
            let body = record_answer::key_reused_body(&command, &first);
            Some(RecordChangeAnswer::KeyReused { command, body })
        }
        Repeat::OtherCaller => Some(RecordChangeAnswer::Internal {
            rule: "key-collision",
            detail: String::from("the key id names a row of another caller"),
        }),
        Repeat::Unread(detail) => Some(RecordChangeAnswer::Internal {
            rule: "row-unread",
            detail,
        }),
    }
}

/// The answer that the row `row` of the key gives before the lock, where it gives one: a settled
/// row of the same caller answers its stored answer, and `key-reused` for other lines. A pending
/// row, whatever its lines, goes on to the lookup under the lock, which holds its zone, so a retry
/// while the first request runs waits for it. So do no row, a row of another caller and a row whose
/// answer does not read. The lookup before the lock of each request and
/// [`ConfigManager::record_repeat`] share this one rule.
fn before_the_lock(
    row: Option<&state::RecordChange>,
    caller: &str,
    fingerprint: [u8; 32],
) -> Option<RecordChangeAnswer> {
    let row = row.filter(|row| !matches!(row.result(), state::RecordResult::Pending { .. }))?;
    match repeat_of(Some(row), caller, fingerprint) {
        Repeat::Settled(stored) => Some(RecordChangeAnswer::Stored(stored)),
        Repeat::Reused { command, first } => {
            let body = record_answer::key_reused_body(&command, &first);
            Some(RecordChangeAnswer::KeyReused { command, body })
        }
        Repeat::New | Repeat::Pending(_) | Repeat::OtherCaller | Repeat::Unread(_) => None,
    }
}

/// The detail of `recovery-owed` where the next start decides the change, which names the way out.
pub const RECOVERY_OWED: &str = "An earlier change with this key waits for the server to start \
                                 again. Restart the server, then send the change again with the \
                                 same key.";

/// The detail of `recovery-owed` where only a later build decides the change, because the running
/// revision does not read its journal: a restart of this build does not clear it.
pub const RECOVERY_LATER_BUILD: &str = "An earlier change with this key waits for a build of the \
                                        server that reads its journal, and a restart of this \
                                        build does not clear it. The reason of its zone in tadoru \
                                        health names the change, and \
                                        manual/server/troubleshooting.md says what to do.";

/// The detail of the `500` of a change of records that stopped inside the server: it can have
/// landed, so the client sends the same key again, which answers what it did.
pub const PANICKED: &str = "the change stopped inside the server, and it can have landed. Send it \
                            again with the same Idempotency-Key, or read the records of the zone";

/// What the repeat lookup before the lock gives a route that asks it alone, as where every place
/// among the writers is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordRepeat {
    /// A settled row of the same caller answers: its stored answer, or `key-reused`.
    Settled(RecordChangeAnswer),
    /// The request goes on to the lock: no row of the key, a pending one whatever its lines, one
    /// that does not read, one of another caller, or a ledger that failed. The lookup under the lock holds a zone for a
    /// pending row and every zone for a row that does not read, so this holds nothing.
    Continue,
}

/// The answer of a failure of the ledger in a start of a change of records, by its kind, so the
/// route answers each by name: unreadable is `row-unread`, a `500` that the command line reads as
/// uncertain; a start that the store refuses is `start-refused`, a `500`, because the route checks
/// the request first; a key whose row waits for the recovery is `503` `recovery-owed`, which no
/// retry passes before a restart; ids that a draw did not find free are `503` `ids-taken`; and the
/// rest say "send it again". A row that waits for a later build gets its own detail under the
/// lock ([`ConfigManager::locked_ledger`]).
pub fn store_answer(error: &state::StoreError) -> RecordChangeAnswer {
    let again = |rule: &'static str, detail: String| RecordChangeAnswer::Again {
        status: 503,
        rule: Some(rule),
        detail,
        retry_after: None,
        command: None,
    };
    match error {
        state::StoreError::Unreadable { .. } => RecordChangeAnswer::Internal {
            rule: "row-unread",
            detail: error.to_string(),
        },
        state::StoreError::Refused { .. } => RecordChangeAnswer::Internal {
            rule: "start-refused",
            detail: error.to_string(),
        },
        state::StoreError::RecoveryOwed { .. } => {
            again("recovery-owed", String::from(RECOVERY_OWED))
        }
        state::StoreError::IdsTaken { .. } => again("ids-taken", error.to_string()),
        _ => RecordChangeAnswer::again(error.to_string()),
    }
}

/// The quota in words, for the detail of a `429`.
fn quota_words(quota: state::RecordQuota) -> &'static str {
    match quota {
        state::RecordQuota::CallerJournal => "the changes of this caller that write a journal",
        state::RecordQuota::CallerQuiet => "the requests of this caller that write nothing",
        state::RecordQuota::ZoneJournal => "the changes of this zone that write a journal",
        state::RecordQuota::ServerJournal => "the changes of this server that write a journal",
    }
}

/// A refusal that the key keeps: its rule, its status and its detail, and the line that caused it,
/// as the row keeps it, so the body quotes the excerpt of the row.
struct Refusal {
    rule: &'static str,
    status: u16,
    detail: String,
    line: Option<state::RefusedLine>,
}

impl ConfigManager {
    /// What the running revision `revision` reads of each journal, taken under the lock of the
    /// applier for every start of a record change, so the store pins each command whose place a
    /// reading still needs. For each zone of an operator that the snapshot
    /// serves, the journals of its chain that a reading reads, each from the floor of the chain:
    /// the current one to its end, and each that a cut replaced through its cut point. A journal
    /// behind a remake, of a deleted zone or of an archive is read by nothing. A journal that a
    /// cut replaced below the floor reads nothing either, and the walk stops there. A zone that
    /// the revision lists with no anchor serves its files, and its journals pin from 0: more than
    /// it must, which is the safe error. The header of the file of each zone is read under the
    /// lock and given to the chain, as the update path gives it, so a current journal that only
    /// its header names is read too, and the fallback from 0 takes it as well. Only a
    /// journal file proven missing is no journal. A record, a chain or a header that does not
    /// read, a file that cannot be looked at, and a header that names another zone are each a
    /// `503`, as the maintainer chose, because bases that read too little would let a pinned
    /// command go. One zone whose journal does not read holds every change of records back, so
    /// the answer names that zone and its way out.
    pub(in crate::command) fn journal_bases(
        &self,
        revision: u64,
    ) -> Result<state::JournalBases, RecordChangeAnswer> {
        let again = |what: String| RecordChangeAnswer::again(what);
        let blocked = |id: &zone::ZoneId, what: String| {
            RecordChangeAnswer::again(format!(
                "{what}, so no change of records goes in until zone {id} is repaired: run tadoru \
                 zone journal cut {id}, or tadoru zone journal remake {id}, with the server stopped"
            ))
        };
        let Some(published) = self.live.as_ref().map(|live| live.snapshot()) else {
            return Err(again(String::from("no configuration is published")));
        };
        if published.revision != revision {
            return Err(again(format!(
                "revision {} runs, and the change read revision {revision}",
                published.revision
            )));
        }
        let record = match self.recorded_generation(revision) {
            Ok(Some(record)) => record,
            Ok(None) => {
                return Err(again(format!(
                    "the record of revision {revision} does not read"
                )));
            }
            Err(error) => return Err(again(error.to_string())),
        };
        let mut bases = state::JournalBases::new(revision);
        for zone in published
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
        {
            let id = zone.id();
            let marks = record
                .journals
                .iter()
                .find(|marks| marks.zone == id.as_str());
            let listed = record.unmarked.iter().any(|listed| listed == id.as_str());
            let path = self
                .roots
                .state
                .path
                .join(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::journal::FILE);
            // Only a file proven missing is no journal. Any other error of the disk can
            // hide a journal that the running zone reads, so it holds the change back.
            let header = match std::fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(blocked(
                        id,
                        format!("the journal of zone {id} cannot be looked at: {error}"),
                    ));
                }
                Ok(_) => match super::journal_prune::read_header(&path) {
                    Some(header) if header.zone == *id => Some(header),
                    Some(header) => {
                        return Err(blocked(
                            id,
                            format!(
                                "the header of the journal of zone {id} names zone {}",
                                header.zone
                            ),
                        ));
                    }
                    None => {
                        return Err(blocked(
                            id,
                            format!("the header of the journal of zone {id} does not read"),
                        ));
                    }
                },
            };
            let chain = self
                .chain_of_zone(id, revision, marks, listed, header.as_ref())
                .map_err(|error| {
                    blocked(
                        id,
                        format!("the ledger cannot give the journals of zone {id}: {error}"),
                    )
                })?;
            match chain {
                Some((chain, _)) => {
                    let base = chain.floor().sequence;
                    for (journal, through) in chain.read_through() {
                        if through.is_some_and(|through| through < base) {
                            break;
                        }
                        bases.bases.insert(journal, span(id, base, through)?);
                    }
                }
                None if listed => {
                    let named = crate::journal::chain::named_by(header.as_ref());
                    let journals =
                        self.control
                            .journals_of(id.as_str(), &named)
                            .map_err(|error| {
                                blocked(
                                    id,
                                    format!(
                                        "the ledger cannot give the journals of zone {id}: {error}"
                                    ),
                                )
                            })?;
                    for journal in journals.iter().map(|journal| journal.journal).chain(named) {
                        bases.bases.insert(journal, span(id, 0, None)?);
                    }
                }
                None => {}
            }
        }
        Ok(bases)
    }

    /// The one entry point of [`super::Payload::RecordChange`], up to step 12. A repeat of a
    /// settled row answers before the lock. Under the lock: the check that the request is still
    /// wanted, the repeat by the key id, the published snapshot, the zone and its kind, the gates
    /// of the zone in their order, and `Zone::edit` with the scheme and the default lifetime of the
    /// zone at the time of `serial_now`, read once. Each refusal is stored under the key with its
    /// command row, and a change in which every line is in effect is the row `unchanged`, each
    /// counted against the caller's quota of rows that wrote nothing. A change that acts then
    /// passes the room for the checkpoint and the checks across files, where a zone past one master
    /// file and a refusal across files are stored. It then asks the admission of its row (step 12)
    /// with the bases of the journals, read once for the request, and checks the refusals of the
    /// append that are known before the rows, each of which stores nothing. Then it lands
    /// ([`ConfigManager::land`]).
    ///
    /// `clock` gives the time in seconds. The lookup before the lock takes a sample of its own. The
    /// try of what the zone owes, at step 1, takes one more where it tries a settlement, as the
    /// time of that settlement. Every step under the lock after the barrier takes the one sample
    /// read right after it: the second lookup, the admission, the bounds of the audit, the start
    /// and the settlement. So a request that waited for the lock across the end of a window reads
    /// the window as it is when it acts.
    pub fn submit_record_change(
        &self,
        submission: &RecordSubmission,
        clock: &dyn Fn() -> i64,
        wanted: &dyn Fn() -> bool,
        serial_now: &dyn Fn() -> i64,
    ) -> RecordChangeOutcome {
        self.submit_record_change_within(submission, (clock, serial_now), wanted, &RECORD_LIMITS)
    }

    /// [`ConfigManager::submit_record_change`] under the quotas `limits`, so a test reaches one.
    /// A panic inside the change is caught here, and its zone held before the answer
    /// ([`ConfigManager::quarantine`]).
    fn submit_record_change_within(
        &self,
        submission: &RecordSubmission,
        clocks: (&dyn Fn() -> i64, &dyn Fn() -> i64),
        wanted: &dyn Fn() -> bool,
        limits: &state::RecordLimits,
    ) -> RecordChangeOutcome {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.submit_record_change_once(submission, clocks, wanted, limits)
        }));
        ran.unwrap_or_else(|_| RecordChangeOutcome::Answered(self.quarantine(submission)))
    }

    /// Hold what a change of records that panicked can have left, and give its answer. A panic
    /// after its pending row leaves the row with no entry in this process, so the zone would take a
    /// second change before a start decides the first, and a zone owes one result at most. So the
    /// lock of the applier is taken again, whatever its poison, and the row of the key read
    /// whatever its window: a pending row holds its zone until the next start, and a row or a
    /// ledger that does not read holds every zone. A settled row, or no row, holds nothing. Then
    /// the answer is `500` `internal`, which stores nothing.
    fn quarantine(&self, submission: &RecordSubmission) -> RecordChangeAnswer {
        let applying = self.hold_applying();
        let key = submission.key();
        let held = match self.control.record_change_of(&key) {
            Ok(Some(row)) => match row.result() {
                state::RecordResult::Pending { place, .. } => {
                    self.hold_pending(row.command(), place.place().journal);
                    "the zone of its pending row"
                }
                state::RecordResult::Settled { .. } => "nothing, because its row settled",
            },
            Ok(None) => "nothing, because it wrote no row",
            Err(_) => {
                let named: String = key
                    .octets()
                    .iter()
                    .map(|octet| format!("{octet:02x}"))
                    .collect();
                self.hold_unread(&named);
                "every zone, because the row of its key does not read"
            }
        };
        tracing::error!(zone = %submission.change().zone(), held, "a change of records stopped inside the server, which holds what it can have left until the next start");
        drop(applying);
        RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from(PANICKED),
        }
    }

    /// The steps of [`ConfigManager::submit_record_change`], under the quotas `limits`.
    fn submit_record_change_once(
        &self,
        submission: &RecordSubmission,
        (clock, serial_now): (&dyn Fn() -> i64, &dyn Fn() -> i64),
        wanted: &dyn Fn() -> bool,
        limits: &state::RecordLimits,
    ) -> RecordChangeOutcome {
        let answered = RecordChangeOutcome::Answered;
        let change = submission.change();
        let (caller, fingerprint) = (change.caller().as_str(), change.fingerprint());
        let lookup = |now: i64| self.control.stored_record_change(&submission.key(), now);
        // Before the lock: a settled row answers, and a pending one, of this request or another,
        // waits for the lookup under the lock, which holds its zone.
        match lookup(clock()) {
            // A row of the key that does not read waits for the lookup under the lock, which holds
            // every zone for it.
            Err(state::StoreError::Unreadable {
                table: "record_changes",
                ..
            }) => {}
            Err(error) => return answered(store_answer(&error)),
            Ok(row) => {
                if let Some(answer) = before_the_lock(row.as_ref(), caller, fingerprint) {
                    return answered(answer);
                }
            }
        }
        let Ok(applying) = self.hold_applying() else {
            return answered(RecordChangeAnswer::Again {
                status: 503,
                rule: Some("stopping"),
                detail: String::from(
                    "the server is stopping and took no change. Send it again once the server is \
                     back",
                ),
                retry_after: None,
                command: None,
            });
        };
        // Step 1, first under the lock: a zone that owes the result of a change of records tries
        // it, at the clock of the request, and takes no change where it stays owed. A
        // pending row that a start left waits for a start.
        match self.tried_barrier(change.zone(), clock) {
            Barrier::Open => {}
            Barrier::Owed { command, reason } => {
                return answered(RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("unsettled"),
                    detail: reason,
                    retry_after: None,
                    command,
                });
            }
            // A zone that the try stopped answers as a stopped zone answers below.
            Barrier::Stopped { reason } => {
                return answered(RecordChangeAnswer::again(format!(
                    "zone {} is stopped in this process: {reason}",
                    change.zone()
                )));
            }
        }
        // The one time of every step under the lock after the barrier.
        let now = clock();
        // Step 2.
        if !wanted() {
            return RecordChangeOutcome::Abandoned;
        }
        // Step 3.
        match lookup(now) {
            Err(error) => return answered(self.locked_ledger(&error)),
            Ok(row) => {
                if let Some(answer) = self.locked_repeat(row.as_ref(), submission) {
                    return answered(answer);
                }
            }
        }
        // Step 4.
        let Some(published) = self.live.as_ref().map(|live| live.snapshot()) else {
            return answered(RecordChangeAnswer::again("no configuration is published"));
        };
        if published.revision == crate::live::Live::NOTHING_PUBLISHED {
            return answered(RecordChangeAnswer::again(
                "no configuration is published yet",
            ));
        }
        let id = change.zone();
        let store = |refusal: Refusal| {
            answered(self.store_refusal(submission, (published.revision, limits), refusal, now))
        };
        // Step 5. A stub zone is held, and of another kind: its records are on its servers.
        let Some(zone) = published
            .zones
            .iter()
            .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
        else {
            if let Some(stub) = published.stubs.iter().find(|stub| stub.id() == id) {
                let source = match stub.source() {
                    zone::StubSource::Static(_) => "a static stub",
                    zone::StubSource::Learned { .. } => "a stub that learns its servers",
                };
                return store(Refusal {
                    rule: "kind",
                    status: 422,
                    detail: format!(
                        "zone {id} is {source}, whose records are on its own servers, and takes \
                         no change of records"
                    ),
                    line: None,
                });
            }
            return store(Refusal {
                rule: "not-held",
                status: 404,
                detail: format!("this server holds no zone {id}"),
                line: None,
            });
        };
        if zone.split() {
            return store(Refusal {
                rule: "kind",
                status: 422,
                detail: format!(
                    "zone {id} is split over more than one file by $INCLUDE, and takes hand \
                     edits alone"
                ),
                line: None,
            });
        }
        // Step 6, in its order.
        if !zone.enabled() {
            return store(Refusal {
                rule: "zone-off",
                status: 409,
                detail: format!("zone {id} is turned off, and takes no change of records"),
                line: None,
            });
        }
        if let Some(frozen) = zone.frozen() {
            return store(Refusal {
                rule: "zone-frozen",
                status: 409,
                detail: format!(
                    "zone {id} is frozen since the freeze at serial {}, and takes no change of \
                     records until its thaw",
                    frozen.serial
                ),
                line: None,
            });
        }
        if let Some(reason) = zone.stopped() {
            return answered(RecordChangeAnswer::again(format!(
                "zone {id} is stopped in this process: {reason}"
            )));
        }
        if matches!(self.head(id), Some(Head::Unsettled { .. })) {
            return answered(RecordChangeAnswer::again(format!(
                "the last append to the journal of zone {id} did not settle, and the zone takes \
                 no change until the next start"
            )));
        }
        // A bare `*` holds for whatever is current, as no `If-Match` does, so it reads no version.
        // An empty list holds for no version, so it is stale whatever the version is, and reads
        // none either: a version that is not known now does not turn it into a `503`.
        if let Some(precondition) = submission.precondition()
            && !precondition.is_any()
        {
            let stale = precondition.is_empty_list() || {
                let Some(version) = self.zone_view().and_then(|view| view.records_version(id))
                else {
                    return answered(RecordChangeAnswer::again(format!(
                        "the version of the records of zone {id} is not known now"
                    )));
                };
                !precondition.holds(&version)
            };
            if stale {
                let detail = match precondition.is_empty_list() {
                    true => format!(
                        "If-Match is a list of no version, which holds for no version of the \
                         records of zone {id}. Read them again, and send the ETag of the read"
                    ),
                    false => format!(
                        "the records of zone {id} changed since the version that If-Match names. \
                         Read them again"
                    ),
                };
                return store(Refusal {
                    rule: "version-moved",
                    status: 409,
                    detail,
                    line: None,
                });
            }
        }
        match self.listed_unanchored(id, published.revision) {
            Err(error) => return answered(RecordChangeAnswer::again(error.to_string())),
            Ok(None) => {
                return answered(RecordChangeAnswer::again(format!(
                    "the record of revision {} does not read",
                    published.revision
                )));
            }
            Ok(Some(true)) => {
                // A zone with no journal at all takes no checkpoint, as after a restore onto a new
                // machine, so its way out is the remake.
                let missing = std::fs::symlink_metadata(self.journal_path(id))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
                let detail = match missing {
                    true => format!(
                        "zone {id} has no journal, and nothing says which updates its files hold. \
                         Stop the server, run tadoru zone journal remake {id}, then tadoru zone \
                         journal settle-freeze {id} --not-frozen, and start the server"
                    ),
                    false => format!(
                        "nothing says which updates the files of zone {id} hold. Run tadoru zone \
                         checkpoint {id}, and where its journal is not whole, tadoru zone journal \
                         remake {id} first"
                    ),
                };
                return store(Refusal {
                    rule: "zone-listed",
                    status: 409,
                    detail,
                    line: None,
                });
            }
            Ok(Some(false)) => {}
        }
        // The steps of the journal, as an update takes them. The change has no command row until
        // its start draws its id, so no row of the ledger answers it here.
        if let Err(failure) = self.remake_missing(&applying, Writing::RecordChange, id) {
            return answered(RecordChangeAnswer::again(failure.to_string()));
        }
        let held = match self.held_replays(&applying, Writing::RecordChange, id) {
            Ok(held) => held,
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
        };
        let lost = std::cell::Cell::new(false);
        let bound = match self.bound_reading(id, published.revision, &lost) {
            Ok(bound) => bound,
            Err(failure) if lost.get() => {
                return store(Refusal {
                    rule: "journal-lost",
                    status: 409,
                    detail: format!(
                        "{failure}. Run tadoru zone journal remake {id} to make it again from \
                         the files"
                    ),
                    line: None,
                });
            }
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
        };
        // The zone serves its journal now, so a reason of the start or of a remake to keep it at
        // its files is over, whatever the change does after, as for an update. Taken to change
        // only where it names the zone, so a change that writes nothing builds no view.
        let mut at_files = self
            .at_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if at_files.contains_key(id) {
            at_files.remove(id);
        }
        drop(at_files);
        // Step 7.
        if !wanted() {
            return RecordChangeOutcome::Abandoned;
        }
        // The time of the serial, read once under the lock, as an update reads it.
        let serial_at = serial_now();
        let Some(at) = u64::try_from(serial_at).ok().and_then(|seconds| {
            std::time::SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
        }) else {
            return answered(RecordChangeAnswer::again(format!(
                "the clock reads {serial_at}, before 1970"
            )));
        };
        // Step 8: the planner and the engine, by the scheme and the default lifetimes of the zone.
        let (scheme, lifetimes) = match edit_settings(zone, &published.server) {
            Ok(settings) => settings,
            Err(answer) => return answered(answer),
        };
        // A merge plans its edit against the zone now, from the file read against its apex outside
        // the lock.
        let planned;
        let (edit, merge) = match change.work() {
            RecordWork::Lines(edit) => (edit, None),
            RecordWork::FileUnread { .. } => {
                return answered(RecordChangeAnswer::again(format!(
                    "zone {id} came while the file was read. Send the file again"
                )));
            }
            RecordWork::File(work) => {
                if work.apex() != zone.apex() {
                    return answered(RecordChangeAnswer::again(format!(
                        "the apex of zone {id} moved while the file was read. Send the file again"
                    )));
                }
                planned = match zone::Edit::of_import(work.import(), zone) {
                    Ok(planned) => planned,
                    Err(error) => {
                        return answered(RecordChangeAnswer::Internal {
                            rule: "internal",
                            detail: format!(
                                "the merge of a file into zone {id} makes no edit: {error}"
                            ),
                        });
                    }
                };
                (&planned.0, Some((work, &planned.1)))
            }
        };
        let effect = |outcomes: &zone::Outcomes, serial: Serial| match merge {
            None => record_outcomes(outcomes.lines(), serial),
            Some((work, _)) => import_counts(outcomes, work.import(), serial),
        };
        let (applied, outcomes) = match zone.edit(edit, scheme, lifetimes, at) {
            Ok(zone::Edited::Unchanged { outcomes, serial }) => {
                let outcomes = match effect(&outcomes, serial) {
                    Ok(outcomes) => outcomes,
                    Err(answer) => return answered(answer),
                };
                let Some(version) = self.zone_view().and_then(|view| view.records_version(id))
                else {
                    return answered(RecordChangeAnswer::again(format!(
                        "the version of the records of zone {id} is not known now"
                    )));
                };
                return answered(self.store_unchanged(
                    submission,
                    (published.revision, limits),
                    (outcomes, &version),
                    now,
                ));
            }
            Ok(zone::Edited::Applied { applied, outcomes }) => {
                #[cfg(test)]
                PLANNED.with(|planned| planned.replace(Some(applied.zone.clone())));
                (applied, outcomes)
            }
            Err(error) => {
                let refusal = match merge {
                    None => refusal_of_edit(error, edit, id),
                    Some((work, lines)) => refusal_of_import(error, (lines, work.text()), id),
                };
                return match refusal {
                    Ok(refusal) => store(refusal),
                    Err(answer) => answered(answer),
                };
            }
        };
        // Where the process holds the serial witness, the serial counts from the row of the apex,
        // before the outcomes, the room and the checks count it. A change
        // that no serial can take is a `503` that keeps nothing.
        let (applied, written) = match self.judge_writer(zone, *applied, scheme, (serial_at, now)) {
            Ok(judged) => judged,
            Err(reason) => return answered(RecordChangeAnswer::again(reason)),
        };
        // Step 10: the room for the checkpoint, then the checks across files.
        let carried = match self.room_after(id, (zone, &applied.zone), &applied.change, &published)
        {
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
            Ok((_, Some(super::room::NoRoom::File(reason)))) => {
                return store(Refusal {
                    rule: "too-large",
                    status: 422,
                    detail: reason,
                    line: None,
                });
            }
            Ok((_, Some(super::room::NoRoom::Set { reason, due }))) => {
                let now = std::time::Instant::now();
                for (zone, place) in due {
                    self.note_room(&zone, place, now);
                }
                return answered(RecordChangeAnswer::Again {
                    status: 503,
                    rule: None,
                    detail: reason,
                    retry_after: Some(ROOM_RETRY),
                    command: None,
                });
            }
            Ok((carried, None)) => carried,
        };
        let zones = match self.set_with(&published, held, applied.zone.clone()) {
            Ok(zones) => zones,
            Err(super::updates::UpdateFailed::Refused { reason, .. }) => {
                return store(Refusal {
                    rule: "cross-file",
                    status: 422,
                    detail: reason,
                    line: None,
                });
            }
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
        };
        // The list of each zone, decided as an update decides it, before anything of the change is
        // written (`command/lists.rs`).
        let publish = super::lists::PublishedAs::Journal {
            id,
            base: zone,
            change: &applied.change,
        };
        let (zones, emptied) = self.listed(zones, publish);
        // Step 12: every bound of a row that writes a journal, before the journal is made, so a
        // change past one makes no journal (step 13). The start stays the authority. The bases
        // are read once for the request, under the lock, for the admission and for the start of
        // its row.
        let bases = match self.journal_bases(published.revision) {
            Ok(bases) => bases,
            Err(answer) => return answered(answer),
        };
        #[cfg(test)]
        if let Some(before) = BEFORE_ADMISSION.with(|hook| hook.borrow_mut().take()) {
            before(self);
        }
        let place = match &bound {
            super::updates::Bound::Journal(open) => Some(open.place()),
            super::updates::Bound::None => None,
        };
        if let Some(answer) = self.admit_journal_row(
            submission,
            (published.revision, limits),
            (&bases, place),
            now,
        ) {
            return answered(answer);
        }
        // The refusals of the append that can be known before the rows: a change that acts on no
        // line, the next sequence of the journal, and the frame of the change, written with a
        // stand-in of the digest, which has the length of the digest of the command that the
        // start draws.
        // A merge that the engine applied is pending whatever its counts: a change of notes
        // alone adds and removes nothing.
        let outcomes = match merge {
            None => acting_outcomes(outcomes.lines(), applied.zone.soa().serial),
            Some((work, _)) => import_counts(&outcomes, work.import(), applied.zone.soa().serial),
        };
        let outcomes = match outcomes {
            Ok(outcomes) => outcomes,
            Err(answer) => return answered(answer),
        };
        let next = place.map_or(Some(1), |place| place.sequence.checked_add(1));
        let serials = (zone.soa().serial, applied.zone.soa().serial);
        if let Err(answer) = frame_fits(next, serials, now, &applied.change) {
            return answered(answer);
        }
        // Steps 13 to 17: the journal, the pending row, the append, the publish and the
        // settlement.
        let Some(live) = self.live.as_ref() else {
            return answered(RecordChangeAnswer::again("no configuration is published"));
        };
        answered(self.land(settle::Landing {
            submission,
            within: (published.revision, limits),
            bases: &bases,
            now,
            bound,
            outcomes,
            serials,
            change: &applied.change,
            zones,
            carried,
            live,
            written,
            emptied,
        }))
    }

    /// Whether a start of `submission` as a row that writes a journal would meet a bound now, in a
    /// read that writes nothing (step 12), with the bases `bases`: the answer of the bound, a
    /// repeat of a row of the key, or a failure of the ledger. A zone at its pinned bound is noted
    /// due for the checkpoint that folds its journal, at `place`, where its journal stands.
    fn admit_journal_row(
        &self,
        submission: &RecordSubmission,
        (revision, limits): (u64, &state::RecordLimits),
        (bases, place): (&state::JournalBases, Option<state::JournalPlace>),
        now: i64,
    ) -> Option<RecordChangeAnswer> {
        let change = submission.change();
        let summary = change.summary();
        let request = request_of(submission, revision, &summary);
        let admission = self.control.admit_record_change(
            &request,
            state::RecordClass::Journal,
            limits,
            bases,
            now,
        );
        match admission {
            Ok(state::RecordAdmission::Admitted) => None,
            Ok(state::RecordAdmission::Held(row)) => Some(
                self.locked_repeat(Some(&row), submission)
                    .unwrap_or_else(|| {
                        RecordChangeAnswer::again("the row of the key went while it was read")
                    }),
            ),
            Ok(state::RecordAdmission::Bound(bound)) => {
                if bound == state::RecordBound::PinnedZone
                    && let Some(place) = place
                {
                    self.note_due(change.zone(), place, std::time::Instant::now());
                }
                Some(bound_answer(bound, change.zone()))
            }
            Err(error) => Some(self.locked_ledger(&error)),
        }
    }

    /// Store `refusal` under the key of `submission`, with its command row, as the start of a row
    /// that wrote nothing, counted against the caller's quota of such rows (step 11), and give its
    /// answer. A start past the quota answers `429`, and a row that answers already answers as a
    /// repeat.
    fn store_refusal(
        &self,
        submission: &RecordSubmission,
        within: (u64, &state::RecordLimits),
        refusal: Refusal,
        now: i64,
    ) -> RecordChangeAnswer {
        let Some(status) = state::ProblemStatus::new(refusal.status) else {
            return RecordChangeAnswer::Internal {
                rule: "internal",
                detail: format!("{} is no status of a stored problem", refusal.status),
            };
        };
        let Some(stored) = state::RecordRefusal::new(refusal.rule, refusal.line) else {
            return RecordChangeAnswer::Internal {
                rule: "internal",
                detail: format!("{} is no rule that a row keeps", refusal.rule),
            };
        };
        // The body quotes the line of the row, so the two say one thing.
        let line = stored.line().cloned();
        let body_for = |command: &CommandId| {
            record_answer::problem_body(
                refusal.rule,
                refusal.status,
                &refusal.detail,
                command,
                line.as_ref(),
            )
        };
        let problem = refusal.detail.clone();
        self.start_settled(
            submission,
            within,
            now,
            (refusal.status, None),
            &body_for,
            |body| match refusal.rule {
                "not-held" => state::RecordStart::NotHeld { problem, body },
                _ => state::RecordStart::Refused {
                    refusal: stored,
                    status,
                    problem,
                    body,
                },
            },
        )
    }

    /// Store the row of a change in which every line was in effect already: `unchanged`, with its
    /// outcomes, its serial and the version of the zone, which the entity tag names (step 8). It
    /// counts against the caller's quota of rows that wrote nothing.
    fn store_unchanged(
        &self,
        submission: &RecordSubmission,
        within: (u64, &state::RecordLimits),
        (outcomes, version): (state::RecordOutcomes, &str),
        now: i64,
    ) -> RecordChangeAnswer {
        let Some(octets) = version_octets(version) else {
            return RecordChangeAnswer::Internal {
                rule: "internal",
                detail: format!("{version} is no version of the records"),
            };
        };
        let body_for = |command: &CommandId| {
            Some(record_answer::change_body(
                command,
                record_answer::ChangeResult::Unchanged { version },
                &outcomes,
            ))
        };
        self.start_settled(
            submission,
            within,
            now,
            (200, Some(format!("\"{version}\""))),
            &body_for,
            |body| state::RecordStart::Unchanged {
                outcomes: outcomes.clone(),
                version: state::RecordsVersion::new(octets),
                body,
            },
        )
    }

    /// Start the row of `submission` with the start that `make` gives for the body of `body_for`,
    /// and give the answer of `status` and `etag` with that body. The body names its own command,
    /// which the start draws. A command id of the key has one length, so a body that fits with a
    /// stand-in fits with the id drawn.
    fn start_settled(
        &self,
        submission: &RecordSubmission,
        (revision, limits): (u64, &state::RecordLimits),
        now: i64,
        (status, etag): (u16, Option<String>),
        body_for: &dyn Fn(&CommandId) -> Option<Vec<u8>>,
        make: impl FnOnce(state::AnswerBody) -> state::RecordStart,
    ) -> RecordChangeAnswer {
        let change = submission.change();
        let summary = change.summary();
        let request = request_of(submission, revision, &summary);
        let body = |command: &CommandId| body_for(command).and_then(state::AnswerBody::new);
        let Some(stand_in) = submission
            .key()
            .command([0; 16])
            .and_then(|command| body(&command))
        else {
            return RecordChangeAnswer::Internal {
                rule: "internal",
                detail: String::from("the answer does not build"),
            };
        };
        let kept = std::cell::RefCell::new(None);
        let bases = match self.journal_bases(revision) {
            Ok(bases) => bases,
            Err(answer) => return answer,
        };
        #[cfg(test)]
        if let Some(before) = BEFORE_ADMISSION.with(|hook| hook.borrow_mut().take()) {
            before(self);
        }
        let started = self
            .control
            .start_record_change(&request, limits, &bases, now, |command| {
                let body = body(command).unwrap_or_else(|| stand_in.clone());
                kept.replace(Some(body.clone()));
                make(body)
            });
        match started {
            Err(error) => self.locked_ledger(&error),
            Ok(state::RecordStarted::New(_)) => match kept.into_inner() {
                Some(body) => RecordChangeAnswer::Stored(Stored {
                    status,
                    etag,
                    body: body.as_bytes().to_vec(),
                }),
                None => RecordChangeAnswer::Internal {
                    rule: "internal",
                    detail: String::from("the start wrote a row with no body"),
                },
            },
            Ok(started) => self.start_answer(started, submission),
        }
    }
}

impl ConfigManager {
    /// The answer of a failure of the ledger under the lock. A row of `record_changes` that does
    /// not read can be a pending change that another writer left, and nothing says which journal it
    /// can change, so every zone is held for it (`Owed::Unread`), and the answer stays `500`
    /// `row-unread`. A key whose row waits for the recovery of a later build says so
    /// (`Until::LaterBuild`), because a restart of this build does not clear it.
    fn locked_ledger(&self, error: &state::StoreError) -> RecordChangeAnswer {
        match error {
            state::StoreError::Unreadable {
                table: "record_changes",
                id,
                ..
            } => self.hold_unread(id),
            state::StoreError::RecoveryOwed { key } if self.waits_for_a_later_build(key) => {
                return RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("recovery-owed"),
                    detail: String::from(RECOVERY_LATER_BUILD),
                    retry_after: None,
                    command: None,
                };
            }
            _ => {}
        }
        store_answer(error)
    }

    /// Whether the change of the key id `key`, in hex, is owed as a row that only a later build
    /// decides. Its command id carries the key id (`records:<key id>:<random>`), so the entry is
    /// found with no read of the ledger. No such entry is the next start.
    fn waits_for_a_later_build(&self, key: &str) -> bool {
        let prefix = format!("records:{key}:");
        self.owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .any(|owed| {
                matches!(owed, super::Owed::Started {
                    command,
                    until: super::Until::LaterBuild,
                } if command.as_str().starts_with(&prefix))
            })
    }

    /// The answer that the row of the key of `submission` gives now, read whatever the bound of the
    /// lookups: its stored answer, `key-reused`, `unsettled` for a row still pending, or the answer
    /// of a ledger that does not answer, which says "send it again" where it can. `None` only where
    /// the ledger says that the key has no row. The merge of a file asks it before it answers a
    /// refusal of the file, which depends on the apex of the zone now, so a settled row of an exact
    /// retry is never hidden behind a parse. It writes nothing and holds nothing.
    pub fn record_answer_now(
        &self,
        submission: &RecordSubmission,
        now: i64,
    ) -> Option<RecordChangeAnswer> {
        let change = submission.change();
        match self.control.stored_record_change(&submission.key(), now) {
            Err(error) => Some(store_answer(&error)),
            Ok(row) => answer_of(repeat_of(
                row.as_ref(),
                change.caller().as_str(),
                change.fingerprint(),
            )),
        }
    }

    /// The repeat lookup before the lock, alone, for a route that asks it before it takes a place
    /// among the writers, and again where every place is taken: a settled row of the same caller
    /// and request answers, and another request under the key is `key-reused`. Anything else goes
    /// on to the lock, where [`ConfigManager::submit_record_change`] looks again, so this writes
    /// nothing and holds nothing.
    pub fn record_repeat(&self, submission: &RecordSubmission, now: i64) -> RecordRepeat {
        let change = submission.change();
        let Ok(row) = self.control.stored_record_change(&submission.key(), now) else {
            return RecordRepeat::Continue;
        };
        match before_the_lock(row.as_ref(), change.caller().as_str(), change.fingerprint()) {
            Some(answer) => RecordRepeat::Settled(answer),
            None => RecordRepeat::Continue,
        }
    }

    /// The answer of a repeat of `row` under the lock, for the change of `submission`, where the
    /// request does not go on. A pending row, of this request or of another under the same key,
    /// which another writer of the ledger started, holds its zone as owing its result
    /// (`Owed::Started`) before the answer, so no writer of the zone's journal passes it until a
    /// start decides it. A zone that owes a result already keeps it.
    fn locked_repeat(
        &self,
        row: Option<&state::RecordChange>,
        submission: &RecordSubmission,
    ) -> Option<RecordChangeAnswer> {
        let change = submission.change();
        if let Some(row) = row
            && let state::RecordResult::Pending { place, .. } = row.result()
        {
            self.hold_pending(row.command(), place.place().journal);
        }
        answer_of(repeat_of(
            row,
            change.caller().as_str(),
            change.fingerprint(),
        ))
    }

    /// The answer of a start of `submission` that made no new row: a row of the key that answers
    /// as a repeat, a quota, or a bound of the audit. Each stores nothing.
    fn start_answer(
        &self,
        started: state::RecordStarted,
        submission: &RecordSubmission,
    ) -> RecordChangeAnswer {
        let change = submission.change();
        match started {
            state::RecordStarted::New(_) => RecordChangeAnswer::Internal {
                rule: "internal",
                detail: String::from("the start made a row where none was asked"),
            },
            state::RecordStarted::Held(row) => self
                .locked_repeat(Some(&row), submission)
                .unwrap_or_else(|| {
                    RecordChangeAnswer::again("the row of the key went while it was read")
                }),
            state::RecordStarted::OverQuota(over) => over_quota(over),
            state::RecordStarted::PinnedZone => audit_full(AuditBound::Zone, change.zone()),
            state::RecordStarted::PinnedServer => audit_full(AuditBound::Server, change.zone()),
            state::RecordStarted::AuditFull { retry_after } => {
                audit_full(AuditBound::Full(retry_after), change.zone())
            }
        }
    }
}

/// The 16 octets of a version of the records, from its 32 hex digits.
pub(in crate::command) fn version_octets(version: &str) -> Option<[u8; 16]> {
    let mut octets = [0; 16];
    if version.len() != 32 {
        return None;
    }
    for (at, octet) in octets.iter_mut().enumerate() {
        *octet = u8::from_str_radix(version.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(octets)
}

/// The scheme of the serial and the default lifetimes of a change of `zone`: each from its
/// `zone.toml`, else from `[zones]` of `server`. A new NS set takes the
/// most specific key: `ns_ttl` of `zone.toml`, then of `[zones]`, then `default_ttl` of
/// `zone.toml`, then of `[zones]`. A lifetime that is no lifetime is a defect,
/// because config bounds it, so it is a `500`.
fn edit_settings(
    zone: &zone::Zone,
    server: &crate::server::Server,
) -> Result<(zone::SerialScheme, zone::AddLifetimes), RecordChangeAnswer> {
    let defaults = server.zone_defaults();
    let overrides = zone.overrides();
    let scheme = overrides.serial().unwrap_or_else(|| defaults.serial());
    let seconds = overrides
        .default_ttl()
        .unwrap_or_else(|| defaults.default_ttl());
    let ns = defaults.ns_lifetime(overrides);
    let lifetimes = zone::AddLifetimes::new(default_lifetime(seconds, zone.id())?)
        .with_ns(default_lifetime(ns, zone.id())?);
    Ok((scheme, lifetimes))
}

/// The default lifetime `seconds` of zone `id` as a lifetime. Config bounds it, so a value past
/// the largest lifetime is a defect, a `500`, and never a `503` that a client sends again.
fn default_lifetime(seconds: u32, id: &zone::ZoneId) -> Result<dns_proto::Ttl, RecordChangeAnswer> {
    dns_proto::Ttl::new(seconds).ok_or_else(|| RecordChangeAnswer::Internal {
        rule: "internal",
        detail: format!(
            "the default lifetime {seconds} of zone {id} is no lifetime, which config bounds"
        ),
    })
}

#[cfg(test)]
thread_local! {
    /// The zone that the last change of this thread planned, so a test reads what the engine
    /// made of the settings before the append.
    static PLANNED: std::cell::RefCell<Option<zone::Zone>> = const { std::cell::RefCell::new(None) };
    /// What a test runs once under the lock, after the bases of the journals and before the
    /// admission of the row, or before the start of a row that writes no journal, as another
    /// writer of the ledger would.
    static BEFORE_ADMISSION: std::cell::RefCell<Option<BeforeAdmission>> =
        const { std::cell::RefCell::new(None) };
}

/// The work of [`BEFORE_ADMISSION`].
#[cfg(test)]
type BeforeAdmission = Box<dyn FnOnce(&ConfigManager)>;

/// What a failure of `Zone::edit` of `edit` on zone `id` stores: a refusal of the zone, a `422`
/// with its rule and its line where one line caused it, and a change that does not replay, the
/// stored `500` `unreplayable`. A zone that this build does not edit is a defect that the gates
/// answer first, a `500` that stores nothing. So is a line of a refusal that a row does not keep:
/// the request alone refused a line with a NUL, so each line here converts.
fn refusal_of_edit(
    error: zone::EditError,
    edit: &zone::Edit,
    id: &zone::ZoneId,
) -> Result<Refusal, RecordChangeAnswer> {
    refusal_of(error, id, &|line| {
        let text = edit.text(line)?;
        let index = u16::try_from(line.index()).ok()?;
        let excerpt = state::Excerpt::new(&text)?;
        state::RefusedLine::new(record_list(line.list()), index, excerpt)
    })
}

/// [`refusal_of_edit`] for the edit of a merge, whose line of the edit `lines` maps to the line
/// of the file `text` where its record starts. The row keeps that line of the file, as `file`,
/// and the excerpt of it, cut at 200 octets. A file can hold a NUL inside a quoted string, which no
/// row keeps, so the excerpt shows each NUL as U+FFFD, and the refusal is stored all the same.
fn refusal_of_import(
    error: zone::EditError,
    (lines, text): (&zone::ImportLines, &str),
    id: &zone::ZoneId,
) -> Result<Refusal, RecordChangeAnswer> {
    refusal_of(error, id, &|line| {
        let at = lines.line_of(line)?;
        let quoted = record_change::line_excerpt(text, at)?.replace('\0', "\u{fffd}");
        let excerpt = state::Excerpt::new(&quoted)?;
        state::RefusedLine::in_file(u32::try_from(at).ok()?, excerpt)
    })
}

/// What a failure of `Zone::edit` on zone `id` stores, with `kept` giving the line of a refusal as
/// the row keeps it.
fn refusal_of(
    error: zone::EditError,
    id: &zone::ZoneId,
    kept: &dyn Fn(zone::EditLine) -> Option<state::RefusedLine>,
) -> Result<Refusal, RecordChangeAnswer> {
    match error {
        zone::EditError::Refused(refused) => {
            // The line as the row keeps it, its excerpt cut once, so the body quotes the row.
            let line = match refused.line() {
                None => None,
                Some(line) => {
                    let Some(kept) = kept(line) else {
                        return Err(RecordChangeAnswer::Internal {
                            rule: "internal",
                            detail: format!(
                                "line {} of {} of the refusal {} names no line that a row keeps",
                                line.index(),
                                line.list().label(),
                                refused.rule()
                            ),
                        });
                    };
                    Some(kept)
                }
            };
            Ok(Refusal {
                rule: refused.rule(),
                status: 422,
                detail: refused.to_string(),
                line,
            })
        }
        error @ zone::EditError::Unreplayable { .. } => Ok(Refusal {
            rule: "unreplayable",
            status: 500,
            detail: error.to_string(),
            line: None,
        }),
        // Steps 5 and 6 answer a zone of this build and a stopped zone first.
        zone::EditError::NotEditable(why) => {
            tracing::error!(zone = %id, %why, "a change of records met a zone that it does not edit");
            Err(RecordChangeAnswer::Internal {
                rule: "internal",
                detail: format!("zone {id} takes no change of records: {why}"),
            })
        }
    }
}

/// The list of a line as the row names it: each of the seven lists of a request.
fn record_list(list: zone::EditList) -> state::RecordList {
    match list {
        zone::EditList::Add => state::RecordList::Add,
        zone::EditList::Remove => state::RecordList::Remove,
        zone::EditList::TurnOff => state::RecordList::TurnOff,
        zone::EditList::TurnOn => state::RecordList::TurnOn,
        zone::EditList::SetTtl => state::RecordList::SetTtl,
        zone::EditList::Replace => state::RecordList::Replace,
        zone::EditList::Notes => state::RecordList::Notes,
    }
}

/// The outcomes of the lines `lines` of a change for its row, with the serial after it. A change
/// of no line or of more than a row keeps is a defect, because the request alone holds 1 to 1,000
/// lines, so it is a `500`.
fn record_outcomes(
    lines: &[(zone::EditList, zone::Outcome)],
    serial: Serial,
) -> Result<state::RecordOutcomes, RecordChangeAnswer> {
    let count = lines.len();
    let lines: Vec<state::RecordOutcome> = lines
        .iter()
        .map(|(list, outcome)| state::RecordOutcome {
            list: record_list(*list),
            acted: *outcome == zone::Outcome::Acted,
        })
        .collect();
    state::RecordOutcomes::new(lines, serial).ok_or_else(|| RecordChangeAnswer::Internal {
        rule: "internal",
        detail: format!("the change has outcomes of {count} lines, which no row keeps"),
    })
}

/// The outcomes of a change that acts, as its pending row keeps them. A change in which no line
/// acts is answered `unchanged` before this, so one here is a defect of the engine: a `500` that
/// stores nothing, known before the pending row, so no journal is made for a start that refuses
/// it.
fn acting_outcomes(
    lines: &[(zone::EditList, zone::Outcome)],
    serial: Serial,
) -> Result<state::RecordOutcomes, RecordChangeAnswer> {
    let outcomes = record_outcomes(lines, serial)?;
    match outcomes.lines().iter().any(|line| line.acted) {
        true => Ok(outcomes),
        false => Err(RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from("the engine applied a change in which no line acts"),
        }),
    }
}

/// The counts of a merge for its row, with the serial after it: the adds that acted, the served
/// records that its replace items take, the adds in effect already, and the records of the file
/// that it skips. Each fits a `u32`, because the file holds 10,000 records at most, so one past it
/// is a defect, a `500`.
fn import_counts(
    outcomes: &zone::Outcomes,
    import: &zone::RecordImport,
    serial: Serial,
) -> Result<state::RecordOutcomes, RecordChangeAnswer> {
    let adds = || {
        outcomes
            .lines()
            .iter()
            .filter(|(list, _)| *list == zone::EditList::Add)
    };
    let count = |count: usize| {
        u32::try_from(count).map_err(|_| RecordChangeAnswer::Internal {
            rule: "internal",
            detail: format!("a merge counts {count} records, which no row keeps"),
        })
    };
    let counts = state::RecordCounts {
        added: count(
            adds()
                .filter(|(_, outcome)| *outcome == zone::Outcome::Acted)
                .count(),
        )?,
        removed: count(outcomes.taken())?,
        in_effect: count(
            adds()
                .filter(|(_, outcome)| *outcome == zone::Outcome::InEffect)
                .count(),
        )?,
        skipped: count(import.skipped())?,
    };
    Ok(state::RecordOutcomes::counted(counts, serial))
}

/// [`record_answer::repeat_of`], for the rows of the store.
fn repeat_of(row: Option<&state::RecordChange>, caller: &str, fingerprint: [u8; 32]) -> Repeat {
    record_answer::repeat_of(row, caller, fingerprint)
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod tests {
    use super::*;
    use crate::Payload;
    use crate::command::record_change::{CallerId, IdempotencyKey, Precondition};
    use crate::command::updates::tests::{
        add, command as update, generation, generation_of_files, journal, note, restarted, serving,
    };
    use dns_proto::{Name, RData};

    /// `count` adds of `h<n>.example.test.`, each a line of its own.
    pub(in crate::command) fn adds(count: usize) -> zone::Lists {
        zone::Lists {
            add: (0..count)
                .map(|at| zone::Sent {
                    item: zone::Add {
                        item: zone::Item::new(
                            Name::from_text(&format!("h{at}.example.test.")).unwrap(),
                            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                        ),
                        lifetime: None,
                    },
                    text: format!("h{at}.example.test. IN A 192.0.2.9"),
                })
                .collect(),
            ..zone::Lists::default()
        }
    }

    /// The record route writes the times of what it changes: a record that it adds takes the time
    /// of its frame, one that it turns off takes the time of the turn and its off flag, and one
    /// that it removes loses its row. Break: queue nothing in the settle of a
    /// record change.
    #[test]
    fn a_record_change_writes_the_times_of_what_it_changes() {
        let (_dir, manager, live) = serving();
        manager.start_record_times();
        let item = || {
            zone::Item::new(
                Name::from_text("h0.example.test.").unwrap(),
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
            )
        };
        let sent = |item: zone::Item| zone::Sent {
            item,
            text: String::from("h0.example.test. IN A 192.0.2.9"),
        };
        let times = |manager: &ConfigManager| {
            manager
                .times_known(&zone::ZoneId::new("example-test").unwrap())
                .flatten()
                .expect("the zone is known")
        };
        assert!(landed(&answer(
            &manager,
            &submission("example-test", "k1", None, "op"),
            110
        )));
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap();
        let h0 = zone
            .holds()
            .find(|record| record.name == Name::from_text("h0.example.test.").unwrap())
            .unwrap();
        let digest = zone::RecordIdentity::of(h0).octets();
        let row = |manager: &ConfigManager| times(manager).rows.get(&digest).copied();
        assert_eq!(
            row(&manager).map(|timed| (timed.at(), timed.off())),
            Some((110, false))
        );

        let off = zone::Lists {
            turn_off: vec![sent(item())],
            ..zone::Lists::default()
        };
        let answered = answer(
            &manager,
            &submission_of("example-test", "k2", None, "op", off),
            120,
        );
        assert!(landed(&answered), "{answered:?}");
        assert_eq!(
            row(&manager).map(|timed| (timed.at(), timed.off())),
            Some((120, true))
        );

        let remove = zone::Lists {
            remove: vec![sent(item())],
            ..zone::Lists::default()
        };
        let answered = answer(
            &manager,
            &submission_of("example-test", "k3", None, "op", remove),
            130,
        );
        assert!(landed(&answered), "{answered:?}");
        assert_eq!(row(&manager), None, "a removal deletes the row");
    }

    pub(in crate::command) fn submission(
        zone: &str,
        key: &str,
        precondition: Option<&str>,
        user: &str,
    ) -> RecordSubmission {
        submission_of(zone, key, precondition, user, adds(1))
    }

    pub(in crate::command) fn submission_of(
        zone: &str,
        key: &str,
        precondition: Option<&str>,
        user: &str,
        lists: zone::Lists,
    ) -> RecordSubmission {
        RecordSubmission::new(
            zone::ZoneId::new(zone).unwrap(),
            CallerId::new("acct-1").unwrap(),
            &IdempotencyKey::new(key).unwrap(),
            lists,
            precondition.map(|text| Precondition::new(text).unwrap()),
            user.to_owned(),
            QuotaScope::Shared,
        )
        .unwrap()
    }

    fn answer(
        manager: &ConfigManager,
        submission: &RecordSubmission,
        now: i64,
    ) -> RecordChangeAnswer {
        match manager.submit_record_change(submission, &|| now, &|| true, &|| now) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        }
    }

    pub(super) fn stored(answer: RecordChangeAnswer) -> Stored {
        match answer {
            RecordChangeAnswer::Stored(stored) => stored,
            other => panic!("not stored: {other:?}"),
        }
    }

    fn rule_of(stored: &Stored) -> String {
        let value: serde_json::Value = serde_json::from_slice(&stored.body).unwrap();
        value["rule"].as_str().unwrap().to_owned()
    }

    /// Start the row of `sent` in the store itself, with the start that `make` gives.
    pub(super) fn start(
        manager: &ConfigManager,
        sent: &RecordSubmission,
        now: i64,
        make: impl FnOnce(&CommandId) -> state::RecordStart,
    ) -> state::RecordStarted {
        start_within(manager, sent, (now, &RECORD_LIMITS), make)
    }

    /// [`start`] under the limits `limits`, with the bases that the manager gives.
    pub(super) fn start_within(
        manager: &ConfigManager,
        sent: &RecordSubmission,
        (now, limits): (i64, &state::RecordLimits),
        make: impl FnOnce(&CommandId) -> state::RecordStart,
    ) -> state::RecordStarted {
        start_on(&manager.control, manager, sent, (now, limits), make)
    }

    /// [`start_within`] through the store `store`, as another writer of the ledger starts it.
    pub(super) fn start_on(
        store: &state::ControlStore,
        manager: &ConfigManager,
        sent: &RecordSubmission,
        (now, limits): (i64, &state::RecordLimits),
        make: impl FnOnce(&CommandId) -> state::RecordStart,
    ) -> state::RecordStarted {
        let summary = sent.change().summary();
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let request = state::RecordRequest {
            key: sent.key(),
            caller: "acct-1",
            fingerprint: sent.change().fingerprint(),
            precondition: None,
            revision,
            zone: sent.change().zone().as_str(),
            user: "op",
            counts_shared_quotas: true,
            kind: sent.change().kind(),
            summary: &summary,
        };
        let bases = manager.journal_bases(revision).unwrap();
        store
            .start_record_change(&request, limits, &bases, now, make)
            .unwrap()
    }

    /// A command of a record change whose row left, kept as audit, of zone `zone` with its place
    /// at `sequence` of `journal`, as a start and a settlement leave it.
    #[cfg(debug_assertions)]
    pub(super) fn kept_command(
        manager: &ConfigManager,
        command: &CommandId,
        zone: &str,
        journal: [u8; 16],
    ) {
        kept_at(manager, command, zone, (journal, 2));
    }

    /// [`kept_command`] with its place at `sequence` of `journal`.
    #[cfg(debug_assertions)]
    pub(super) fn kept_at(
        manager: &ConfigManager,
        command: &CommandId,
        zone: &str,
        (journal, sequence): ([u8; 16], u64),
    ) {
        let connection = manager.control.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
                 generation, received_at, finished_at) \
                 VALUES (?1, NULL, 'api', 'op', 'kept', 'activated', NULL, NULL, 50, 50)",
                [command.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                [command.as_str(), zone],
            )
            .unwrap();
        let hex: String = journal.iter().map(|octet| format!("{octet:02x}")).collect();
        connection
            .execute(
                &format!(
                    "INSERT INTO journal_places (command, journal, sequence) \
                     VALUES (?1, X'{hex}', {sequence})"
                ),
                [command.as_str()],
            )
            .unwrap();
    }

    /// The start of a pending row: one add that acted, at a place of a journal.
    pub(in crate::command) fn pending() -> state::RecordStart {
        let place = state::RecordPlace::new(state::JournalPlace {
            journal: [7; 16],
            sequence: 1,
        })
        .unwrap();
        let acted = state::RecordOutcome {
            list: state::RecordList::Add,
            acted: true,
        };
        state::RecordStart::Pending {
            place,
            outcomes: state::RecordOutcomes::new(vec![acted], Serial::new(2)).unwrap(),
        }
    }

    pub(super) fn meta(extra: &str) -> Payload {
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("{extra}{}", crate::command::tests::ZONE_META),
        }
    }

    /// A zone that the server does not hold, a zone turned off and a frozen zone are each stored
    /// under the key, with its command row and the command id in the body, and a repeat gets the
    /// same bytes. A request that is no longer wanted stores nothing.
    #[test]
    fn each_refusal_of_the_gates_is_stored_under_the_key() {
        let (_dir, manager, _live) = serving();
        let not_held = stored(answer(
            &manager,
            &submission("no-zone", "k1", None, "op"),
            100,
        ));
        assert_eq!(
            (not_held.status, rule_of(&not_held)),
            (404, String::from("not-held"))
        );
        assert_eq!(
            stored(answer(
                &manager,
                &submission("no-zone", "k1", None, "op"),
                110
            )),
            not_held,
            "a repeat"
        );
        let value: serde_json::Value = serde_json::from_slice(&not_held.body).unwrap();
        let command = tadoru_core::CommandId::new(value["command"].as_str().unwrap()).unwrap();
        assert!(
            manager.control.get(&command).unwrap().is_some(),
            "its command row"
        );

        let abandoned = manager.submit_record_change(
            &submission("example-test", "k2", None, "op"),
            &|| 120,
            &|| false,
            &|| 120,
        );
        assert_eq!(abandoned, RecordChangeOutcome::Abandoned);
        let key = submission("example-test", "k2", None, "op").key();
        assert!(
            manager
                .control
                .stored_record_change(&key, 120)
                .unwrap()
                .is_none()
        );
        // Before step 5, so a zone not held stores nothing either.
        let abandoned = manager.submit_record_change(
            &submission("no-zone", "k5", None, "op"),
            &|| 120,
            &|| false,
            &|| 120,
        );
        assert_eq!(abandoned, RecordChangeOutcome::Abandoned);
        let key = submission("no-zone", "k5", None, "op").key();
        assert!(
            manager
                .control
                .stored_record_change(&key, 120)
                .unwrap()
                .is_none()
        );

        generation(&manager, "off", meta("enabled = false\n"), 200);
        let off = stored(answer(
            &manager,
            &submission("example-test", "k3", None, "op"),
            210,
        ));
        assert_eq!((off.status, rule_of(&off)), (409, String::from("zone-off")));
        generation(&manager, "on", meta(""), 220);
        manager
            .freeze(
                &zone::ZoneId::new("example-test").unwrap(),
                tadoru_core::CommandId::new("freeze-1").unwrap(),
                crate::command::tests::by_hand(),
                230,
            )
            .unwrap();
        let frozen = stored(answer(
            &manager,
            &submission("example-test", "k4", None, "op"),
            240,
        ));
        assert_eq!(
            (frozen.status, rule_of(&frozen)),
            (409, String::from("zone-frozen"))
        );
        assert_eq!(
            stored(answer(
                &manager,
                &submission("example-test", "k3", None, "op"),
                250
            )),
            off,
            "the zone came back, and the refusal under the key holds"
        );
    }

    /// A rename of the account and another `If-Match` get the first answer of the key: a repeat
    /// compares the caller id and the fingerprint alone. A stored
    /// `version-moved` holds after the version comes back, so a refusal under a key never turns
    /// into an apply.
    #[test]
    fn a_repeat_gets_the_first_answer_and_a_stored_version_moved_holds() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let version =
            |manager: &ConfigManager| manager.zone_view().unwrap().records_version(&id).unwrap();
        let first = version(&manager);
        let tag = format!("\"{first}\"");
        generation(&manager, "comment", meta("# a comment\n"), 200);
        assert_ne!(version(&manager), first);
        let moved = stored(answer(
            &manager,
            &submission("example-test", "k1", Some(&tag), "alice"),
            210,
        ));
        assert_eq!(
            (moved.status, rule_of(&moved)),
            (409, String::from("version-moved"))
        );
        let renamed = submission("example-test", "k1", Some("*"), "alice-renamed");
        assert_eq!(
            stored(answer(&manager, &renamed, 220)),
            moved,
            "a rename and another If-Match"
        );
        generation(&manager, "back", meta(""), 230);
        assert_eq!(version(&manager), first, "the version came back");
        assert_eq!(
            stored(answer(
                &manager,
                &submission("example-test", "k1", Some(&tag), "alice"),
                240
            )),
            moved,
            "the stored refusal holds"
        );
        // Another key with the version that is current passes the gate, and meets the end of
        // this build.
        let passes = answer(
            &manager,
            &submission("example-test", "k2", Some(&tag), "alice"),
            250,
        );
        assert!(landed(&passes), "{passes:?}");
    }

    /// An `If-Match` that is an empty list holds for no version: the stored `409` `version-moved`,
    /// whose row keeps the list as `,`. It reads no version, so a view whose states do not read,
    /// where a tag answers `503`, stores it all the same, and a repeat gets it again.
    #[test]
    fn an_empty_if_match_list_is_a_stored_version_moved() {
        let (_dir, manager, _live) = serving();
        let empty = submission("example-test", "k1", Some(","), "alice");
        let moved = stored(answer(&manager, &empty, 200));
        assert_eq!(
            (moved.status, rule_of(&moved)),
            (409, String::from("version-moved"))
        );
        let row = manager
            .control
            .stored_record_change(&empty.key(), 210)
            .unwrap()
            .unwrap();
        assert_eq!(row.precondition(), Some(","));
        let id = zone::ZoneId::new("example-test").unwrap();
        let tag = format!(
            "\"{}\"",
            manager.zone_view().unwrap().records_version(&id).unwrap()
        );
        manager.lose_view();
        let unknown = answer(
            &manager,
            &submission("example-test", "k2", Some(&tag), "alice"),
            220,
        );
        assert!(
            matches!(&unknown, RecordChangeAnswer::Again { status: 503, detail, .. }
                if detail.contains("is not known now")),
            "{unknown:?}"
        );
        manager.lose_view();
        let lost = submission("example-test", "k3", Some(","), "alice");
        let first = stored(answer(&manager, &lost, 230));
        assert_eq!(
            (first.status, rule_of(&first)),
            (409, String::from("version-moved"))
        );
        assert_eq!(
            stored(answer(&manager, &lost, 240)),
            first,
            "a repeat gets it again"
        );
    }

    /// A row of 1,000 lines answers a repeat with its body byte for byte and its entity tag. A
    /// pending row answers `503` `unsettled` with its command, and another request under its key
    /// is `key-reused` with `pending`.
    #[test]
    fn a_stored_answer_of_1000_lines_reads_back_byte_for_byte() {
        let (_dir, manager, _live) = serving();
        let big = submission_of("example-test", "big", None, "op", adds(1000));
        let lines: Vec<state::RecordOutcome> = (0..1000)
            .map(|_| state::RecordOutcome {
                list: state::RecordList::Add,
                acted: false,
            })
            .collect();
        let outcomes = state::RecordOutcomes::new(lines, Serial::new(1)).unwrap();
        let version = "0f".repeat(16);
        let body = std::cell::RefCell::new(Vec::new());
        start(&manager, &big, 100, |command| {
            let bytes = record_answer::change_body(
                command,
                record_answer::ChangeResult::Unchanged { version: &version },
                &outcomes,
            );
            body.replace(bytes.clone());
            state::RecordStart::Unchanged {
                outcomes: outcomes.clone(),
                version: state::RecordsVersion::new([0x0f; 16]),
                body: state::AnswerBody::new(bytes).unwrap(),
            }
        });
        let again = stored(answer(&manager, &big, 110));
        let value: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
        let golden = format!(
            "{{\"command\":{},\"result\":\"unchanged\",\"version\":\"{version}\",\"serial\":1,\
             \"outcomes\":{{\"add\":[{}],\"remove\":[],\"turn_off\":[],\"turn_on\":[],\
             \"set_ttl\":[]}}}}",
            value["command"],
            vec!["\"in_effect\""; 1000].join(",")
        );
        assert_eq!(String::from_utf8(again.body.clone()).unwrap(), golden);
        assert_eq!(again.body, body.into_inner(), "byte for byte");
        assert_eq!(again.status, 200);
        assert_eq!(again.etag, Some(format!("\"{version}\"")));

        let waiting = submission("example-test", "waits", None, "op");
        let state::RecordStarted::New(command) = start(&manager, &waiting, 120, |_| pending())
        else {
            panic!("a new row");
        };
        // Another request under the key meets the pending row under the lock: `key-reused`, which
        // names the pending row, and the zone of that row is held from then on. A repeat of the
        // first request then meets the barrier of its zone: `503` `unsettled` with its command.
        let other = submission_of("example-test", "waits", None, "op", adds(2));
        let RecordChangeAnswer::KeyReused {
            command: named,
            body,
        } = answer(&manager, &other, 130)
        else {
            panic!("key-reused");
        };
        assert_eq!(named, command);
        assert!(
            String::from_utf8(body)
                .unwrap()
                .ends_with("\"first\":\"pending\"}")
        );
        let pending = answer(&manager, &waiting, 140);
        assert!(
            matches!(&pending, RecordChangeAnswer::Again {
                status: 503,
                rule: Some("unsettled"),
                command: Some(held),
                ..
            } if *held == command),
            "{pending:?}"
        );
    }

    /// A refused line goes through `store_refusal` as the row keeps it: the row, the first body and
    /// the repeat quote one excerpt of a line of 16 KiB, cut once at the last character boundary at
    /// or before octet 200.
    #[test]
    fn a_stored_line_is_one_excerpt_in_the_row_and_the_body() {
        let (_dir, manager, _live) = serving();
        let text = format!("x{}", "é".repeat(8 * 1024));
        let kept = &text[..199];
        let line = state::RefusedLine::new(
            state::RecordList::Remove,
            999,
            state::Excerpt::new(&text).unwrap(),
        )
        .unwrap();
        let sent = submission("example-test", "k1", None, "op");
        let refusal = Refusal {
            rule: "absent",
            status: 422,
            detail: String::from("the zone holds no such record"),
            line: Some(line),
        };
        let first = stored(manager.store_refusal(
            &sent,
            (
                manager.live.as_ref().unwrap().snapshot().revision,
                &RECORD_LIMITS,
            ),
            refusal,
            100,
        ));
        let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
        assert_eq!(
            (&value["list"], &value["index"], &value["excerpt"]),
            (
                &serde_json::json!("remove"),
                &serde_json::json!(999),
                &serde_json::json!(kept)
            )
        );
        let row = manager
            .control
            .stored_record_change(&sent.key(), 100)
            .unwrap()
            .unwrap();
        let state::RecordResult::Settled {
            settled: state::RecordSettled::Refused { refusal, .. },
            ..
        } = row.result()
        else {
            panic!("{row:?}");
        };
        assert_eq!(refusal.line().unwrap().excerpt().as_str(), kept, "the row");
        assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");
    }

    /// A start that finds the audit full, and too few of it that can go, is a `503`
    /// `audit-full` that stores nothing. The pinned bounds of a zone and of the server, which a
    /// journal start meets, answer `audit-full` with one tick.
    #[test]
    fn a_bound_of_the_audit_stores_nothing() {
        let (_dir, manager, _live) = serving();
        let limits = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        let within = |key: &str, now: i64| match manager.submit_record_change_within(
            &submission("no-zone", key, None, "op"),
            (&|| now, &|| now),
            &|| true,
            &limits,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        // The first command fills the audit, and its row in the window holds it there.
        assert_eq!(stored(within("k1", 100)).status, 404);
        let full = within("k2", 110);
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        let key = submission("no-zone", "k2", None, "op").key();
        assert!(
            manager
                .control
                .stored_record_change(&key, 110)
                .unwrap()
                .is_none()
        );
        assert_eq!(stored(within("k1", 120)).status, 404, "a repeat");

        let id = zone::ZoneId::new("example-test").unwrap();
        for (bound, retry) in [
            (AuditBound::Zone, Some(60)),
            (AuditBound::Server, Some(60)),
            (AuditBound::Full(Some(7)), Some(7)),
            (AuditBound::Full(None), None),
        ] {
            let RecordChangeAnswer::Again {
                status,
                rule,
                retry_after,
                command,
                ..
            } = audit_full(bound, &id)
            else {
                panic!("{bound:?}");
            };
            assert_eq!(
                (status, rule, retry_after, command),
                (503, Some("audit-full"), retry, None),
                "{bound:?}"
            );
        }
    }

    /// The bases name what the running revision reads. A command whose place the journal of a
    /// zone still reads is pinned: a quiet start at the bound of the audit cannot take it, and is
    /// `audit-full`, and a journal start meets the pinned bound of the zone and of the server. A
    /// command whose journal no revision reads, as an archive leaves one, pins nothing, and a
    /// quiet start takes it to make room.
    #[cfg(debug_assertions)]
    #[test]
    fn the_bases_pin_a_place_that_a_reading_needs() {
        let (_dir, manager, _live) = serving();
        use crate::command::updates::tests::{add, command as update};
        manager
            .submit_update(update("u1", add("a", 1)), 100)
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let journal = match manager.head(&id) {
            Some(crate::command::updates::Head::At { place, .. }) => place.journal,
            other => panic!("{other:?}"),
        };
        let pinned = submission("example-test", "kept", None, "op")
            .key()
            .command([1; 16])
            .unwrap();
        kept_command(&manager, &pinned, "example-test", journal);
        let one = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        let quiet = |key: &str| match manager.submit_record_change_within(
            &submission("no-zone", key, None, "op"),
            (&|| 200, &|| 200),
            &|| true,
            &one,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        let full = quiet("k1");
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        assert!(
            manager.control.get(&pinned).unwrap().is_some(),
            "still pinned"
        );
        for (limits, expected) in [
            (
                state::RecordLimits {
                    zone_pinned: quota(1),
                    ..RECORD_LIMITS
                },
                state::RecordStarted::PinnedZone,
            ),
            (
                state::RecordLimits {
                    server_pinned: quota(1),
                    ..RECORD_LIMITS
                },
                state::RecordStarted::PinnedServer,
            ),
        ] {
            let sent = submission("example-test", "journal", None, "op");
            assert_eq!(
                start_within(&manager, &sent, (210, &limits), |_| pending()),
                expected
            );
        }

        let (_dir, manager, _live) = serving();
        let archived = submission("example-test", "kept", None, "op")
            .key()
            .command([2; 16])
            .unwrap();
        kept_command(&manager, &archived, "example-test", [9; 16]);
        let quiet = |key: &str| match manager.submit_record_change_within(
            &submission("no-zone", key, None, "op"),
            (&|| 200, &|| 200),
            &|| true,
            &one,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        assert_eq!(stored(quiet("k2")).status, 404, "room was made");
        assert!(manager.control.get(&archived).unwrap().is_none(), "it went");

        let id = zone::ZoneId::new("example-test").unwrap();
        assert!(matches!(
            span(&id, 5, Some(3)),
            Err(RecordChangeAnswer::Internal {
                rule: "internal",
                ..
            })
        ));
        assert!(span(&id, 3, Some(3)).is_ok());
    }

    /// The kept command `n` of the key `kept`, with its place at `place`.
    #[cfg(debug_assertions)]
    fn kept_n(manager: &ConfigManager, n: u8, place: ([u8; 16], u64)) -> CommandId {
        let command = submission("example-test", "kept", None, "op")
            .key()
            .command([n; 16])
            .unwrap();
        kept_at(manager, &command, "example-test", place);
        command
    }

    /// A quiet start under `limits`, answered.
    fn quiet_within(
        manager: &ConfigManager,
        key: &str,
        limits: &state::RecordLimits,
    ) -> RecordChangeAnswer {
        match manager.submit_record_change_within(
            &submission("no-zone", key, None, "op"),
            (&|| 200, &|| 200),
            &|| true,
            limits,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        }
    }

    /// The journal of the zone after one update, and the revision that runs.
    pub(super) fn first_journal(manager: &ConfigManager) -> ([u8; 16], u64) {
        use crate::command::updates::tests::{add, command as update};
        manager
            .submit_update(update("u1", add("a", 1)), 100)
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let journal = match manager.head(&id) {
            Some(crate::command::updates::Head::At { place, .. }) => place.journal,
            other => panic!("{other:?}"),
        };
        (journal, manager.live.as_ref().unwrap().snapshot().revision)
    }

    /// The bases follow the whole chain of a zone: two cuts, each replaced journal read through
    /// its cut point, and a current journal that only the header of its file names. A command at a
    /// place of each is pinned: a quiet start at the bound of the audit takes none, and a journal
    /// start counts all four against the pinned bounds of the zone and of the server.
    #[cfg(debug_assertions)]
    #[test]
    fn the_bases_follow_two_cuts_and_a_journal_of_a_header() {
        let (dir, manager, _live) = serving();
        let (first, revision) = first_journal(&manager);
        let (second, third, fourth) = ([0x21; 16], [0x22; 16], [0x23; 16]);
        let cut = |journal, from, at| {
            manager
                .control
                .record_replacement(
                    journal,
                    "example-test",
                    0,
                    [0; 32],
                    revision,
                    state::Replacement::Cut { from, at },
                    state::FreezeRead::Unread,
                )
                .unwrap();
        };
        cut(second, first, 2);
        cut(third, second, 4);
        // The current journal is in its file alone, a cut of the third at 5.
        let zones = dir.path().join("state").join(crate::zones::DIR);
        std::fs::remove_file(crate::command::updates::tests::journal(&dir)).unwrap();
        let header = zone::journal::Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: zone::journal::JournalId::new(fourth),
            base: 0,
            base_checksum: [0; 32],
            replacement: Some(zone::journal::Replacement::Cut {
                at: 5,
                from: zone::journal::JournalId::new(third),
            }),
        };
        drop(crate::journal::Journal::create(&zones, &header).unwrap());
        let kept = [
            kept_n(&manager, 1, (first, 2)),
            kept_n(&manager, 2, (second, 3)),
            kept_n(&manager, 3, (third, 5)),
            kept_n(&manager, 4, (fourth, 6)),
        ];
        let four = state::RecordLimits {
            audit_rows: quota(4),
            ..RECORD_LIMITS
        };
        let full = quiet_within(&manager, "k1", &four);
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        for command in &kept {
            assert!(manager.control.get(command).unwrap().is_some(), "{command}");
        }
        for (limits, expected) in [
            (
                state::RecordLimits {
                    zone_pinned: quota(4),
                    ..RECORD_LIMITS
                },
                state::RecordStarted::PinnedZone,
            ),
            (
                state::RecordLimits {
                    server_pinned: quota(4),
                    ..RECORD_LIMITS
                },
                state::RecordStarted::PinnedServer,
            ),
        ] {
            let sent = submission("example-test", "journal", None, "op");
            assert_eq!(
                start_within(&manager, &sent, (210, &limits), |_| pending()),
                expected
            );
        }
    }

    /// A remake stops the chain: the journal that it replaced is read by nothing, so a command
    /// there pins nothing, and a quiet start at the bound of the audit takes it.
    #[cfg(debug_assertions)]
    #[test]
    fn a_remake_stops_the_bases() {
        let (_dir, manager, _live) = serving();
        let (first, revision) = first_journal(&manager);
        manager
            .control
            .record_replacement(
                [0x31; 16],
                "example-test",
                0,
                [0; 32],
                revision,
                state::Replacement::Remake { from: Some(first) },
                state::FreezeRead::Unread,
            )
            .unwrap();
        let behind = kept_n(&manager, 1, (first, 0));
        let one = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        assert_eq!(stored(quiet_within(&manager, "k1", &one)).status, 404);
        assert!(manager.control.get(&behind).unwrap().is_none(), "it went");
    }

    /// A header of a journal that does not read gives no bases, so a start is a `503` that stores
    /// nothing and names the zone that holds it back, with the way out.
    #[test]
    fn a_header_that_does_not_read_gives_no_bases() {
        let (dir, manager, _live) = serving();
        first_journal(&manager);
        std::fs::write(crate::command::updates::tests::journal(&dir), b"no header").unwrap();
        let sent = submission("no-zone", "k1", None, "op");
        let answered = quiet_within(&manager, "k1", &RECORD_LIMITS);
        assert!(
            matches!(&answered, RecordChangeAnswer::Again { status: 503, detail, .. }
                if detail.contains("header")
                    && detail.contains("until zone example-test is repaired")
                    && detail.contains("tadoru zone journal cut example-test")),
            "{answered:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
    }

    /// The journal file of zone `zone`, replaced by a journal of `journal` with the header alone.
    fn header_only(
        dir: &tempfile::TempDir,
        zone: &str,
        journal: [u8; 16],
        replacement: Option<zone::journal::Replacement>,
    ) {
        let zones = dir.path().join("state").join(crate::zones::DIR);
        std::fs::remove_file(crate::command::updates::tests::journal(dir)).unwrap();
        let header = zone::journal::Header {
            zone: zone::ZoneId::new(zone).unwrap(),
            id: zone::journal::JournalId::new(journal),
            base: 0,
            base_checksum: [0; 32],
            replacement,
        };
        drop(crate::journal::Journal::create(&zones, &header).unwrap());
        if zone != "example-test" {
            std::fs::rename(
                zones.join(zone).join(crate::journal::FILE),
                crate::command::updates::tests::journal(dir),
            )
            .unwrap();
        }
    }

    /// A journal file that cannot be looked at is not a missing one: only a file proven missing
    /// is no journal. A start is a `503` that stores nothing and names the zone, and the command at
    /// a place of the journal that only the header names stays, and still pins the audit once the
    /// file reads again.
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_that_cannot_be_looked_at_holds_the_change_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, manager, _live) = serving();
        let (first, _) = first_journal(&manager);
        let fourth = [0x24; 16];
        header_only(
            &dir,
            "example-test",
            fourth,
            Some(zone::journal::Replacement::Cut {
                at: 1,
                from: zone::journal::JournalId::new(first),
            }),
        );
        let kept = kept_n(&manager, 1, (fourth, 2));
        let one = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        let directory = dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("example-test");
        let mode = |mode| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        let answered = quiet_within(&manager, "k1", &one);
        mode(0o755);
        assert!(
            matches!(&answered, RecordChangeAnswer::Again { status: 503, rule: None, detail, .. }
                if detail.contains("the journal of zone example-test cannot be looked at")
                    && detail.contains("until zone example-test is repaired")),
            "{answered:?}"
        );
        let sent = submission("no-zone", "k1", None, "op");
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
        assert!(manager.control.get(&kept).unwrap().is_some());
        let full = quiet_within(&manager, "k1", &one);
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        assert!(manager.control.get(&kept).unwrap().is_some());
    }

    /// A header in the journal file of a zone that names another zone does not read as that
    /// zone's: a start is a `503` that stores nothing and names both zones.
    #[test]
    fn a_header_of_another_zone_gives_no_bases() {
        let (dir, manager, _live) = serving();
        first_journal(&manager);
        header_only(&dir, "other-test", [0x25; 16], None);
        let answered = quiet_within(&manager, "k1", &RECORD_LIMITS);
        assert!(
            matches!(&answered, RecordChangeAnswer::Again { status: 503, rule: None, detail, .. }
                if detail.contains("the header of the journal of zone example-test names zone \
                     other-test")
                    && detail.contains("until zone example-test is repaired")),
            "{answered:?}"
        );
        let sent = submission("no-zone", "k1", None, "op");
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
    }

    /// A zone that a rollback lists with no anchor pins the journal that only the header of its
    /// file names, as well as those of the ledger: a quiet start at the bound of the audit keeps a
    /// command there, and a journal start counts it against the pinned bound of the zone.
    #[cfg(debug_assertions)]
    #[test]
    fn a_listed_zone_pins_the_journal_of_its_header() {
        let (dir, manager, _live) = serving();
        first_journal(&manager);
        generation(
            &manager,
            "note",
            crate::command::updates::tests::note(),
            250,
        );
        generation(&manager, "back", crate::Payload::Rollback { to: 1 }, 300);
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let fifth = [0x26; 16];
        header_only(&dir, "example-test", fifth, None);
        let pinned = kept_n(&manager, 1, (fifth, 1));
        let one = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        let full = quiet_within(&manager, "k1", &one);
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        assert!(manager.control.get(&pinned).unwrap().is_some());
        let limits = state::RecordLimits {
            zone_pinned: quota(1),
            ..RECORD_LIMITS
        };
        let sent = submission("example-test", "journal", None, "op");
        assert_eq!(
            start_within(&manager, &sent, (210, &limits), |_| pending()),
            state::RecordStarted::PinnedZone
        );
    }

    /// A zone that a rollback lists with no anchor pins its journals from 0, so a command at the
    /// first place of its journal holds the audit.
    #[cfg(debug_assertions)]
    #[test]
    fn a_listed_zone_pins_its_journals_from_zero() {
        let (_dir, manager, _live) = serving();
        let (first, _) = first_journal(&manager);
        generation(
            &manager,
            "note",
            crate::command::updates::tests::note(),
            250,
        );
        generation(&manager, "back", crate::Payload::Rollback { to: 1 }, 300);
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let pinned = kept_n(&manager, 1, (first, 0));
        let one = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        let full = quiet_within(&manager, "k1", &one);
        assert!(
            matches!(
                &full,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{full:?}"
        );
        assert!(manager.control.get(&pinned).unwrap().is_some());
    }

    /// A stored refusal counts against the caller's quota of rows that wrote nothing, just before
    /// its insert: past it, the answer is `429` with the time until the oldest row leaves the
    /// window, and nothing is stored (step 11).
    #[test]
    fn a_refusal_past_the_quota_of_the_caller_stores_nothing() {
        let (_dir, manager, _live) = serving();
        let limits = state::RecordLimits {
            caller_quiet: quota(1),
            ..RECORD_LIMITS
        };
        let within = |key: &str, now: i64| match manager.submit_record_change_within(
            &submission("no-zone", key, None, "op"),
            (&|| now, &|| now),
            &|| true,
            &limits,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        assert_eq!(stored(within("k1", 100)).status, 404);
        let over = within("k2", 200);
        let RecordChangeAnswer::Again {
            status: 429,
            retry_after,
            ..
        } = over
        else {
            panic!("429: {over:?}");
        };
        assert_eq!(retry_after, Some(24 * 60 * 60 - 100));
        let key = submission("no-zone", "k2", None, "op").key();
        assert!(
            manager
                .control
                .stored_record_change(&key, 200)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            stored(within("k1", 210)).status,
            404,
            "a repeat is never refused"
        );
    }

    /// A static stub and a stub that learns its servers are held, of another kind: each is a
    /// stored `422` `kind`, not a `404`, and a repeat gets the same bytes.
    #[test]
    fn a_stub_is_stored_as_another_kind() {
        let (_dir, manager, live) = serving();
        let file = |path: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content: content.to_owned(),
        };
        let stubs = Payload::Batch(vec![
            file(
                "zones/lab-stub/zone.toml",
                "name = \"lab.example\"\nkind = \"stub\"\n",
            ),
            file(
                "zones/lab-stub/records.zone",
                "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
            ),
            file(
                "zones/corp-stub/zone.toml",
                "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.53\"]\n",
            ),
        ]);
        generation(&manager, "stubs", stubs, 100);
        assert_eq!(live.snapshot().stubs.iter().len(), 2);
        for (id, says) in [("lab-stub", "a static stub"), ("corp-stub", "learns")] {
            let sent = submission(id, id, None, "op");
            let first = stored(answer(&manager, &sent, 110));
            assert_eq!((first.status, rule_of(&first)), (422, String::from("kind")));
            let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
            assert!(value["detail"].as_str().unwrap().contains(says), "{value}");
            assert_eq!(stored(answer(&manager, &sent, 120)), first, "a repeat");
        }
    }

    /// A stored body that is not one JSON object makes its row unreadable: an exact repeat and a
    /// request of other lines under the key each answer `row-unread`, which stores nothing,
    /// and never the bytes of the row.
    #[test]
    fn a_stored_body_that_is_not_one_object_does_not_read() {
        let (_dir, manager, _live) = serving();
        for (key, body) in [("k1", &b"]"[..]), ("k2", b"{\"a\":1"), ("k3", b"\"x\"")] {
            let sent = submission("no-zone", key, None, "op");
            start(&manager, &sent, 100, |_| state::RecordStart::NotHeld {
                problem: String::from("why"),
                body: state::AnswerBody::new(body.to_vec()).unwrap(),
            });
            let other = submission_of("no-zone", key, None, "op", adds(2));
            for asked in [&sent, &other] {
                let answered = answer(&manager, asked, 110);
                assert!(
                    matches!(
                        &answered,
                        RecordChangeAnswer::Internal {
                            rule: "row-unread",
                            ..
                        }
                    ),
                    "{key}: {answered:?}"
                );
            }
        }
    }

    /// Each failure of the ledger keeps its kind in the answer, so the route answers each by name.
    /// A pending row of an earlier era makes a start of its key `recovery-owed`, with the way out
    /// and no `Retry-After`, and nothing is written.
    #[cfg(debug_assertions)]
    #[test]
    fn the_ledger_answers_each_failure_by_its_kind() {
        let again = |answer: RecordChangeAnswer| match answer {
            RecordChangeAnswer::Again {
                status: 503, rule, ..
            } => rule,
            other => panic!("{other:?}"),
        };
        let internal = |answer: RecordChangeAnswer| match answer {
            RecordChangeAnswer::Internal { rule, .. } => rule,
            other => panic!("{other:?}"),
        };
        let key = String::from("ab");
        assert_eq!(
            again(store_answer(&state::StoreError::RecoveryOwed { key })),
            Some("recovery-owed")
        );
        assert_eq!(
            again(store_answer(&state::StoreError::IdsTaken { draws: 4 })),
            Some("ids-taken")
        );
        let refused = state::StoreError::Refused {
            problem: String::from("no"),
        };
        assert_eq!(internal(store_answer(&refused)), "start-refused");
        let unreadable = state::StoreError::Unreadable {
            table: "record_changes",
            id: String::from("ab"),
            problem: String::from("a body"),
        };
        assert_eq!(internal(store_answer(&unreadable)), "row-unread");
        let failed = state::StoreError::Failed {
            operation: "reading",
            problem: String::from("busy"),
        };
        assert_eq!(again(store_answer(&failed)), None);

        let (_dir, manager, _live) = serving();
        let sent = submission("no-zone", "owed", None, "op");
        let state::RecordStarted::New(command) = start(&manager, &sent, 100, |_| pending()) else {
            panic!("a new row");
        };
        let rows = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row(
                    "SELECT (SELECT count(*) FROM record_changes) + (SELECT count(*) FROM commands)",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        };
        manager
            .control
            .lock_for_tests()
            .execute("UPDATE record_change_era SET era = era + 1", [])
            .unwrap();
        let before = rows(&manager);
        assert_eq!(
            answer(&manager, &sent, 110),
            RecordChangeAnswer::Again {
                status: 503,
                rule: Some("recovery-owed"),
                detail: String::from(RECOVERY_OWED),
                retry_after: None,
                command: None,
            }
        );
        assert_eq!(rows(&manager), before, "nothing written");
        // The entry of the change holds the zone of its row. A request of that zone under the key
        // meets the barrier first, which answers `unsettled` with what decides the change. A
        // request of another zone under the key passes that barrier and meets the start, which
        // answers `recovery-owed` with the detail of what decides it: a restart of this build does
        // not clear a row that only a later build decides.
        let own = Some(zone::ZoneId::new("no-zone").unwrap());
        let elsewhere = submission("example-test", "owed", None, "op");
        for (until, detail, reason) in [
            (
                super::super::Until::LaterBuild,
                RECOVERY_LATER_BUILD,
                "the recovery of a later build",
            ),
            (
                super::super::Until::NextStart,
                RECOVERY_OWED,
                "which the next start decides",
            ),
        ] {
            manager.owed.lock().unwrap().insert(
                own.clone(),
                super::super::Owed::started(command.clone(), until),
            );
            let held = answer(&manager, &sent, 120);
            assert!(
                matches!(&held, RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("unsettled"),
                    detail: said,
                    ..
                } if said.contains(reason)),
                "{until:?}: {held:?}"
            );
            let other = answer(&manager, &elsewhere, 130);
            assert!(
                matches!(&other, RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("recovery-owed"),
                    detail: said,
                    retry_after: None,
                    ..
                } if said == detail),
                "{until:?}: {other:?}"
            );
        }
        assert!(RECOVERY_LATER_BUILD.contains("a restart of this build does not clear it"));
        assert_eq!(rows(&manager), before, "nothing written");
    }

    /// A pending row goes on to the lock whatever its lines: the lookup alone gives `Continue` for
    /// a request with other lines under its key, and holds nothing. The lookup under the lock then
    /// answers `key-reused` with the first answer `pending`, and holds the zones of the row, so no
    /// other change passes it before a start decides it.
    #[test]
    fn a_pending_row_with_other_lines_goes_on_to_the_lock() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let waits = submission("example-test", "k1", None, "op");
        start(&manager, &waits, 100, |_| pending());
        let others = submission_of("example-test", "k1", None, "op", adds(2));
        assert_eq!(manager.record_repeat(&others, 110), RecordRepeat::Continue);
        assert_eq!(
            manager.owed_barrier(&id),
            None,
            "the lookup alone holds nothing"
        );
        let reused = answer(&manager, &others, 120);
        assert!(
            matches!(&reused, RecordChangeAnswer::KeyReused { body, .. }
                if String::from_utf8_lossy(body).contains("\"first\":\"pending\"")),
            "{reused:?}"
        );
        assert!(
            manager.owed_barrier(&id).is_some(),
            "the lock holds the zone of the row"
        );
        let next = answer(&manager, &submission("example-test", "k2", None, "op"), 130);
        assert!(
            matches!(
                &next,
                RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("unsettled"),
                    ..
                }
            ),
            "{next:?}"
        );
    }

    /// The repeat lookup alone answers a settled row of the same request, and `key-reused` for
    /// other lines under the key. No row, a pending row and a row that does not read go on to the
    /// lock and hold nothing, where the locked path holds every zone for the row that does not
    /// read.
    #[cfg(debug_assertions)]
    #[test]
    fn the_lookup_alone_answers_a_settled_row_and_holds_nothing() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let sent = submission("example-test", "k1", None, "op");
        let first = answer(&manager, &sent, 100);
        let RecordChangeAnswer::Stored(kept) = &first else {
            panic!("{first:?}");
        };
        assert_eq!(kept.status, 200);
        assert_eq!(
            manager.record_repeat(&sent, 110),
            RecordRepeat::Settled(first.clone())
        );
        let reused = submission_of("example-test", "k1", None, "op", adds(2));
        assert!(matches!(manager.record_repeat(&reused, 110),
                RecordRepeat::Settled(RecordChangeAnswer::KeyReused { body, .. })
                    if String::from_utf8_lossy(&body).contains("key-reused")),);
        let new = submission("example-test", "k2", None, "op");
        assert_eq!(manager.record_repeat(&new, 110), RecordRepeat::Continue);
        let waits = submission("other-test", "k3", None, "op");
        start(&manager, &waits, 120, |_| pending());
        assert_eq!(manager.record_repeat(&waits, 130), RecordRepeat::Continue);
        assert_eq!(
            manager.owed_barrier(&id),
            None,
            "the lookup alone holds nothing"
        );
        let row = manager
            .control
            .stored_record_change(&sent.key(), 140)
            .unwrap()
            .unwrap();
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "DROP TRIGGER record_change_zone_stays_on_delete;
                 DELETE FROM command_zones WHERE command = '{}';",
                row.command()
            ))
            .unwrap();
        assert_eq!(manager.record_repeat(&sent, 150), RecordRepeat::Continue);
        assert_eq!(
            manager.owed_barrier(&id),
            None,
            "nothing held before the lock"
        );
        assert!(matches!(
            answer(&manager, &sent, 160),
            RecordChangeAnswer::Internal {
                rule: "row-unread",
                ..
            }
        ));
        assert!(
            manager.owed_barrier(&id).is_some(),
            "the lock holds every zone"
        );
    }

    /// An update moves the head, and the change of records reads the gates on the zone that the
    /// head serves: an unsettled head answers `503` and stores nothing.
    #[test]
    fn an_unsettled_head_stores_nothing() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(update("u1", add("h1", 1)), 100)
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let place = match manager.head(&id) {
            Some(Head::At { place, .. }) => place,
            other => panic!("{other:?}"),
        };
        manager.set_head(&id, Head::Unsettled { known: place });
        let again = answer(&manager, &submission("example-test", "k1", None, "op"), 110);
        assert!(
            matches!(again, RecordChangeAnswer::Again { status: 503, .. }),
            "{again:?}"
        );
        let key = submission("example-test", "k1", None, "op").key();
        assert!(
            manager
                .control
                .stored_record_change(&key, 110)
                .unwrap()
                .is_none()
        );
    }

    /// A zone that a rollback lists as unmarked with no anchor stores `zone-listed`, which names
    /// the checkpoint, and a journal that the marks name and that is gone stores `journal-lost`,
    /// which names the remake (step 6).
    #[test]
    fn a_listed_zone_and_a_lost_journal_are_stored() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(update("u1", add("a", 1)), 200)
            .unwrap();
        generation(
            &manager,
            "note",
            crate::command::updates::tests::note(),
            250,
        );
        generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
        let listed = stored(answer(
            &manager,
            &submission("example-test", "k1", None, "op"),
            310,
        ));
        assert_eq!(
            (listed.status, rule_of(&listed)),
            (409, String::from("zone-listed"))
        );
        let value: serde_json::Value = serde_json::from_slice(&listed.body).unwrap();
        assert!(
            value["detail"]
                .as_str()
                .unwrap()
                .contains("tadoru zone checkpoint example-test"),
            "{value}"
        );

        let (dir, manager, _live) = serving();
        let header = zone::journal::Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: crate::journal::new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        crate::journal::Journal::create(&dir.path().join("state").join(crate::zones::DIR), &header)
            .unwrap();
        generation(
            &manager,
            "note",
            crate::command::updates::tests::note(),
            150,
        );
        manager
            .submit_update(update("u1", add("a", 1)), 200)
            .unwrap();
        std::fs::remove_file(crate::command::updates::tests::journal(&dir)).unwrap();
        manager.heads.lock().unwrap().clear();
        let id = zone::ZoneId::new("example-test").unwrap();
        manager.set_at_files(&id, String::from("a reason before the change"));
        let lost = stored(answer(
            &manager,
            &submission("example-test", "k2", None, "op"),
            300,
        ));
        assert_eq!(
            (lost.status, rule_of(&lost)),
            (409, String::from("journal-lost"))
        );
        assert!(
            manager.at_files.lock().unwrap().contains_key(&id),
            "a zone that bound refuses stays at its files"
        );
        let value: serde_json::Value = serde_json::from_slice(&lost.body).unwrap();
        assert!(
            value["detail"]
                .as_str()
                .unwrap()
                .contains("tadoru zone journal remake example-test"),
            "{value}"
        );
    }

    /// The gates answer in a fixed order, so the refusal that a key keeps does not hang on which of
    /// two a zone breaks: turned off before a stale `If-Match`, frozen before it, and a stale
    /// `If-Match` before a zone that a rollback lists. A request still wanted at step 2 and no
    /// longer at step 7 stores nothing.
    #[test]
    fn the_gates_answer_in_their_order() {
        let stale = format!("\"{}\"", "00".repeat(16));
        let rule = |manager: &ConfigManager, key: &str| {
            let sent = submission("example-test", key, Some(&stale), "op");
            rule_of(&stored(answer(manager, &sent, 400)))
        };
        let (_dir, manager, live) = serving();
        generation(&manager, "off", meta("enabled = false\n"), 100);
        assert_eq!(rule(&manager, "k1"), "zone-off");
        generation(&manager, "on", meta(""), 110);
        manager
            .freeze(
                &zone::ZoneId::new("example-test").unwrap(),
                CommandId::new("freeze-1").unwrap(),
                crate::command::tests::by_hand(),
                120,
            )
            .unwrap();
        assert_eq!(rule(&manager, "k2"), "zone-frozen");
        // Turned off and frozen: turned off comes first, and its repeat holds. No path of the
        // configuration makes a zone both, because a frozen zone takes no generation and a zone
        // turned off takes no freeze, so the zones are put in place by hand.
        let snapshot = live.snapshot();
        let frozen = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap();
        assert!(frozen.frozen().is_some());
        let both = frozen.clone().with_enabled(false);
        live.publish_zones(
            std::sync::Arc::new(snapshot.zones.with_zone(both).unwrap()),
            |_| {},
        );
        let both = submission("example-test", "k6", None, "op");
        let off = stored(answer(&manager, &both, 140));
        assert_eq!((off.status, rule_of(&off)), (409, String::from("zone-off")));
        assert_eq!(stored(answer(&manager, &both, 150)), off, "a repeat");

        let (_dir, manager, _live) = serving();
        manager
            .submit_update(update("u1", add("a", 1)), 200)
            .unwrap();
        generation(&manager, "note", note(), 250);
        generation(&manager, "back", Payload::Rollback { to: 1 }, 300);
        assert_eq!(rule(&manager, "k3"), "version-moved");
        assert_eq!(
            rule_of(&stored(answer(
                &manager,
                &submission("example-test", "k4", None, "op"),
                400
            ))),
            "zone-listed"
        );

        let (_dir, manager, _live) = serving();
        let asked = std::cell::Cell::new(0);
        let once = || {
            asked.set(asked.get() + 1);
            asked.get() == 1
        };
        let sent = submission("example-test", "k5", None, "op");
        let outcome = manager.submit_record_change(&sent, &|| 100, &once, &|| 100);
        assert_eq!(outcome, RecordChangeOutcome::Abandoned);
        assert_eq!(asked.get(), 2, "asked at step 2 and at step 7");
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 100)
                .unwrap()
                .is_none()
        );
    }

    /// A bare `*` reads no version, as no `If-Match` does: where no view of the zones is in place,
    /// as before the first release of the lock after a start, `*` goes on, and a tag answers `503`
    /// and stores nothing.
    #[test]
    fn a_bare_wildcard_reads_no_version() {
        let (_dir, manager, _live) = serving();
        manager.view.store(None);
        let any = answer(
            &manager,
            &submission("example-test", "k1", Some("*"), "op"),
            100,
        );
        assert!(landed(&any), "{any:?}");
        // The release of the lock puts a view in place again.
        assert!(manager.zone_view().is_some());
        manager.view.store(None);
        let tag = format!("\"{}\"", "0f".repeat(16));
        let sent = submission("example-test", "k2", Some(&tag), "op");
        let unknown = answer(&manager, &sent, 100);
        assert!(
            matches!(unknown, RecordChangeAnswer::Again { status: 503, .. }),
            "{unknown:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 100)
                .unwrap()
                .is_none()
        );
    }

    /// The first way out that the refusal of a freeze names for a zone whose journal is missing: a
    /// change of its records makes the journal again, and the freeze then lands. The control: the
    /// freeze before the change is refused. Break: refuse the freeze after the change.
    #[test]
    fn a_change_of_records_lets_a_zone_whose_journal_is_missing_freeze() {
        let (dir, manager, _live) = serving();
        let gone = crate::command::updates::tests::missing_in_place(&dir, &manager);
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        let freeze = |name: &str, now: i64| {
            manager.freeze(
                &zone::ZoneId::new("example-test").unwrap(),
                crate::command::tests::id(name),
                crate::command::tests::by_hand(),
                now,
            )
        };
        let refused = freeze("freeze-1", 100).unwrap_err().to_string();
        assert!(
            refused.contains("POST /api/zones/example-test/records"),
            "{refused}"
        );
        let answered = answer(&manager, &submission("example-test", "k1", None, "op"), 110);
        assert!(landed(&answered), "{answered:?}");
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let example = zone::ZoneId::new("example-test").unwrap();
        let (_, reading) = crate::journal::Journal::open(&zones, &example).unwrap();
        assert_eq!(
            reading.header.replacement,
            Some(zone::journal::Replacement::Remake { from: Some(gone) }),
            "the change makes the journal again as a remake"
        );
        assert!(matches!(
            freeze("freeze-2", 120),
            Ok(crate::command::Freeze::Made(_))
        ));
    }

    /// A change of records has no command row before its start, so a command that the ledger
    /// keeps under the id of the key with no random octets, as audit after its row left the
    /// window, does not stop the remake of a missing journal.
    #[cfg(debug_assertions)]
    #[test]
    fn a_kept_command_of_the_key_stops_no_remake() {
        let (dir, manager, _live) = serving();
        let header = zone::journal::Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: crate::journal::new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let revision = manager.generations.current().unwrap().unwrap();
        manager
            .control
            .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        drop(crate::journal::Journal::create(&zones, &header).unwrap());
        manager.control.record_in_place(header.id.octets()).unwrap();
        drop(manager);
        std::fs::remove_file(journal(&dir)).unwrap();
        let (manager, _live, _replayed) = restarted(&dir);
        let sent = submission("example-test", "k1", None, "op");
        // A command of a record change that its row left, kept as audit. Only a start writes
        // such a command, so the test writes it as the start leaves it.
        let kept = sent.key().command([0; 16]).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute(
                "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
                 generation, received_at, finished_at) \
                 VALUES (?1, NULL, 'api', 'op', 'kept', 'failed', 'kept', NULL, 100, 100)",
                [kept.as_str()],
            )
            .unwrap();
        let answered = answer(&manager, &sent, 110);
        assert!(landed(&answered), "{answered:?}");
        assert!(journal(&dir).exists(), "the journal is made again");
    }

    /// The listed gate reads the chain of its own zone alone, so a listed zone whose chain the
    /// ledger cannot give passes the gate of another zone. The bases of the journals then read
    /// every zone, so it holds back every change of records with a `503` that stores nothing and
    /// names it.
    #[cfg(debug_assertions)]
    #[test]
    fn an_unreadable_zone_holds_back_every_record_change() {
        let (dir, manager, _live) = serving();
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.to_owned(),
        };
        let other = Payload::Batch(vec![
            file(
                "zone.toml",
                "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            ),
            file(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.other.test.\nns IN A 192.0.2.2\n",
            ),
        ]);
        generation(&manager, "other", other, 100);
        let zones = dir.path().join("state").join(crate::zones::DIR);
        std::fs::create_dir_all(zones.join("other-test")).unwrap();
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'0102', 'other-test', 0, zeroblob(32), 0, 1);
                 PRAGMA ignore_check_constraints = OFF;",
            )
            .unwrap();
        generation_of_files(&manager, "note", note(), 150);
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["other-test"]);
        // The listed gate passes. The bounds of a journal row then read what every zone pins, and a
        // zone whose chain the ledger cannot give holds the start back with a `503` that stores
        // nothing, because bases that read too little would let a pinned command go.
        let sent = submission("example-test", "k1", None, "op");
        let answered = answer(&manager, &sent, 200);
        assert!(
            matches!(&answered, RecordChangeAnswer::Again { status: 503, rule: None, detail, .. }
                if detail.contains("the ledger cannot give the journals of zone other-test")
                    && detail.contains("until zone other-test is repaired")),
            "{answered:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none(),
            "no zone-listed is stored"
        );
    }

    /// One line of `list` of the record `text` at `owner`, A `192.0.2.<last>`.
    fn one(list: zone::EditList, owner: &str, last: u8) -> zone::Lists {
        fn sent<T>(item: T, text: &str) -> zone::Sent<T> {
            zone::Sent {
                item,
                text: text.to_owned(),
            }
        }
        let item = zone::Item::new(
            Name::from_text(owner).unwrap(),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
        );
        let text = format!("{owner} IN A 192.0.2.{last}");
        match list {
            zone::EditList::Add => zone::Lists {
                add: vec![sent(
                    zone::Add {
                        item,
                        lifetime: None,
                    },
                    &text,
                )],
                ..zone::Lists::default()
            },
            zone::EditList::Remove => zone::Lists {
                remove: vec![sent(item, &text)],
                ..zone::Lists::default()
            },
            zone::EditList::TurnOff => zone::Lists {
                turn_off: vec![sent(item, &text)],
                ..zone::Lists::default()
            },
            _ => zone::Lists {
                turn_on: vec![sent(item, &text)],
                ..zone::Lists::default()
            },
        }
    }

    /// A change whose every line is in effect is the row `unchanged` with its outcomes, its
    /// serial and the version of the zone as its entity tag, and a repeat gets the same bytes. It
    /// ends a reason of the zone to stay at its files, as an update does.
    #[test]
    fn a_change_in_effect_is_stored_unchanged() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        manager.set_at_files(&id, String::from("a reason of the start"));
        let version = manager.zone_view().unwrap().records_version(&id).unwrap();
        let held = submission_of(
            "example-test",
            "k1",
            None,
            "op",
            one(zone::EditList::Add, "ns.example.test.", 1),
        );
        let first = stored(answer(&manager, &held, 100));
        assert_eq!(first.status, 200);
        assert_eq!(first.etag, Some(format!("\"{version}\"")));
        let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
        assert_eq!(value["result"], "unchanged");
        assert_eq!(value["version"], version.as_str());
        assert_eq!(value["serial"], 1);
        assert_eq!(value["outcomes"]["add"], serde_json::json!(["in_effect"]));
        assert_eq!(stored(answer(&manager, &held, 110)), first, "a repeat");
        assert!(
            !manager.at_files.lock().unwrap().contains_key(&id),
            "the zone serves its journal now"
        );
    }

    /// A refusal of the zone is stored with its rule, and with the list, the index and the
    /// excerpt of its line where one line caused it. The last NS record of the apex names none.
    #[test]
    fn a_refusal_of_the_zone_is_stored_with_its_line() {
        let (_dir, manager, _live) = serving();
        let absent = stored(answer(
            &manager,
            &submission_of(
                "example-test",
                "k1",
                None,
                "op",
                one(zone::EditList::TurnOff, "gone.example.test.", 7),
            ),
            100,
        ));
        let value: serde_json::Value = serde_json::from_slice(&absent.body).unwrap();
        assert_eq!(
            (absent.status, rule_of(&absent)),
            (422, String::from("absent"))
        );
        assert_eq!(value["list"], "turn_off");
        assert_eq!(value["index"], 0);
        assert_eq!(value["excerpt"], "gone.example.test. IN A 192.0.2.7");
        let ns = zone::Lists {
            remove: vec![zone::Sent {
                item: zone::Item::new(
                    Name::from_text("example.test.").unwrap(),
                    RData::Ns(Name::from_text("ns.example.test.").unwrap()),
                ),
                text: String::from("example.test. IN NS ns.example.test."),
            }],
            ..zone::Lists::default()
        };
        let last = stored(answer(
            &manager,
            &submission_of("example-test", "k2", None, "op", ns),
            110,
        ));
        let value: serde_json::Value = serde_json::from_slice(&last.body).unwrap();
        assert_eq!(
            (last.status, rule_of(&last)),
            (422, String::from("last-apex-ns"))
        );
        assert!(value.get("list").is_none(), "{value}");
    }

    /// The lines of `one` of an add, with a note of `gone.example.test.`, which the zone does not
    /// hold, and a replace of the set of `x.example.org.`, which is outside the zone: the lists of
    /// the change of records.
    fn with_notes(note: bool, replace: bool) -> zone::Lists {
        let mut lists = one(zone::EditList::Add, "new.example.test.", 9);
        if note {
            lists.notes.push(zone::Note {
                item: zone::Item::new(
                    Name::from_text("gone.example.test.").unwrap(),
                    RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7)),
                ),
                comment: zone::NoteField::Set(String::from("a secret comment")),
                expires_at: zone::NoteField::Keep,
            });
        }
        if replace {
            lists.replace.push(zone::Replace {
                owner: Name::from_text("x.example.org.").unwrap(),
                rtype: dns_proto::RecordType::A,
            });
        }
        lists
    }

    /// A key of a change of `v3` used again by the same lines with a note, of `v4`, is
    /// `key-reused`, and so is the other way, while a repeat of the same lines gets the stored
    /// answer.
    #[test]
    fn a_key_is_reused_across_the_two_fingerprints() {
        let (_dir, manager, _live) = serving();
        for (key, first, then) in [("k1", false, true), ("k2", true, false)] {
            // The same add of a record of its own, and a note of it where `note`, which lands.
            let lists = |note: bool| {
                let owner = format!("{key}.example.test.");
                let mut lists = one(zone::EditList::Add, &owner, 9);
                if note {
                    lists.notes.push(zone::Note {
                        item: zone::Item::new(
                            Name::from_text(&owner).unwrap(),
                            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                        ),
                        comment: zone::NoteField::Set(String::from("new")),
                        expires_at: zone::NoteField::Keep,
                    });
                }
                lists
            };
            let landed = stored(answer(
                &manager,
                &submission_of("example-test", key, None, "op", lists(first)),
                100,
            ));
            assert_eq!(
                landed.status,
                200,
                "{}",
                String::from_utf8_lossy(&landed.body)
            );
            // A repeat of the same lines gets the stored bytes and the ETag.
            let repeat = stored(answer(
                &manager,
                &submission_of("example-test", key, None, "op", lists(first)),
                105,
            ));
            assert_eq!(repeat, landed, "{key}");
            assert!(landed.etag.is_some(), "{key}");
            let other = answer(
                &manager,
                &submission_of("example-test", key, None, "op", lists(then)),
                110,
            );
            assert!(
                matches!(other, RecordChangeAnswer::KeyReused { .. }),
                "{key}: {other:?}"
            );
        }
    }

    /// A refusal of the zone at a note and at a replace item is stored with the list, the index
    /// and the excerpt of that line, which quotes no comment, and a repeat gets the same bytes.
    #[test]
    fn a_refusal_at_a_note_or_a_replace_item_is_stored_with_its_line() {
        let (_dir, manager, _live) = serving();
        for (key, lists, rule, list, excerpt) in [
            (
                "k1",
                with_notes(true, false),
                "absent",
                "notes",
                "gone.example.test. IN A 192.0.2.7 comment=set expires_at=keep",
            ),
            (
                "k2",
                with_notes(false, true),
                "outside-zone",
                "replace",
                "x.example.org. A",
            ),
        ] {
            let sent = submission_of("example-test", key, None, "op", lists);
            let first = stored(answer(&manager, &sent, 100));
            let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
            assert_eq!((first.status, rule_of(&first)), (422, String::from(rule)));
            assert_eq!(value["list"], list);
            assert_eq!(value["index"], 0);
            assert_eq!(value["excerpt"], excerpt);
            assert!(!String::from_utf8_lossy(&first.body).contains("secret"));
            let again = stored(answer(&manager, &sent, 120));
            assert_eq!((again.status, again.body), (422, first.body));
        }
    }

    /// A refused line of 16 KiB with a character of two octets across octet 200 is a stored `422`,
    /// never a `500` past the bound of a stored answer. The body and the row quote one excerpt, cut
    /// once at the last character boundary at or before octet 200, and a repeat gets the same
    /// bytes.
    #[test]
    fn a_long_line_is_stored_with_one_excerpt() {
        let (_dir, manager, _live) = serving();
        let mut lists = one(zone::EditList::TurnOff, "gone.example.test.", 7);
        let text = format!(
            "gone.example.test. IN A 192.0.2.7 x{}",
            "é".repeat(8 * 1024)
        );
        lists.turn_off[0].text = text.clone();
        let sent = submission_of("example-test", "k1", None, "op", lists);
        let first = stored(answer(&manager, &sent, 100));
        assert_eq!(
            (first.status, rule_of(&first)),
            (422, String::from("absent"))
        );
        let value: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
        let mut end = 200;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        assert_eq!(end, 199);
        assert_eq!(value["excerpt"], text[..end]);
        let row = manager
            .control
            .stored_record_change(&sent.key(), 100)
            .unwrap()
            .unwrap();
        let state::RecordResult::Settled {
            settled: state::RecordSettled::Refused { refusal, .. },
            ..
        } = row.result()
        else {
            panic!("{row:?}");
        };
        let line = refusal.line().unwrap();
        assert_eq!(line.excerpt().as_str(), &text[..end], "the row");
        assert_eq!(
            line.place(),
            state::LinePlace::List {
                list: state::RecordList::TurnOff,
                index: 0
            }
        );
        assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");
    }

    /// A change in effect on a zone that is not at its files builds no view, as a refused update
    /// builds none: the reader finds the same view after its row `unchanged`.
    #[test]
    fn a_change_in_effect_builds_no_view() {
        let (_dir, manager, _live) = serving();
        let before = manager.zone_view().unwrap();
        let lists = one(zone::EditList::Add, "ns.example.test.", 1);
        let sent = submission_of("example-test", "k1", None, "op", lists);
        assert_eq!(stored(answer(&manager, &sent, 100)).status, 200);
        assert!(std::sync::Arc::ptr_eq(
            &before,
            &manager.zone_view().unwrap()
        ));
    }

    /// A change that does not replay is a stored `500` `unreplayable`, whose repeat gets the same
    /// bytes. A zone that this build does not edit is a `500` that stores nothing.
    #[test]
    fn a_failure_of_the_engine_is_stored_or_answered() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let sent = submission("example-test", "k1", None, "op");
        let unreplayable = zone::EditError::Unreplayable {
            name: Name::from_text("h0.example.test.").unwrap(),
            rtype: dns_proto::RecordType::A,
        };
        let Ok(refusal) = refusal_of_edit(unreplayable, sent.change().edit(), &id) else {
            panic!("stored");
        };
        assert_eq!((refusal.rule, refusal.status), ("unreplayable", 500));
        let first = stored(manager.store_refusal(
            &sent,
            (
                manager.live.as_ref().unwrap().snapshot().revision,
                &RECORD_LIMITS,
            ),
            refusal,
            100,
        ));
        assert_eq!(
            (first.status, rule_of(&first)),
            (500, String::from("unreplayable"))
        );
        assert_eq!(stored(answer(&manager, &sent, 110)), first, "a repeat");

        let other = submission("example-test", "k2", None, "op");
        let stopped = zone::EditError::NotEditable(zone::NotEditable::Stopped);
        let answered = refusal_of_edit(stopped, other.change().edit(), &id);
        assert!(
            matches!(
                answered,
                Err(RecordChangeAnswer::Internal {
                    rule: "internal",
                    ..
                })
            ),
            "{:?}",
            answered.err()
        );
        assert!(
            manager
                .control
                .stored_record_change(&other.key(), 110)
                .unwrap()
                .is_none()
        );
    }

    /// The scheme of the serial and the default lifetime come from `zone.toml` first, else from
    /// `[zones]`, else from their defaults. Outcomes that no row keeps are a `500`.
    #[test]
    fn the_settings_of_a_change_come_from_its_zone_first() {
        let (_dir, manager, live) = serving();
        let settings = |live: &crate::live::Live| {
            let snapshot = live.snapshot();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id().as_str() == "example-test")
                .unwrap();
            let Ok((scheme, lifetimes)) = edit_settings(zone, &snapshot.server) else {
                panic!("settings");
            };
            (scheme, lifetimes.of(dns_proto::RecordType::A).seconds())
        };
        assert_eq!(settings(&live), (zone::SerialScheme::Increment, 3600));
        generation(
            &manager,
            "zones",
            crate::command::tests::replace(
                "server.toml",
                "[zones]\nserial = \"unixtime\"\ndefault_ttl = 900\n",
            ),
            100,
        );
        assert_eq!(settings(&live), (zone::SerialScheme::UnixTime, 900));
        generation(
            &manager,
            "zone",
            meta("serial = \"date\"\ndefault_ttl = 600\n"),
            110,
        );
        assert_eq!(settings(&live), (zone::SerialScheme::Date, 600));
        assert!(matches!(
            record_outcomes(&[], Serial::new(1)),
            Err(RecordChangeAnswer::Internal {
                rule: "internal",
                ..
            })
        ));
    }

    /// A change that acts takes the scheme of the serial and the default lifetime of its zone, for
    /// each source of them: the defaults, `increment` and 3,600 seconds, give the serial after
    /// the one served; `[zones]` with `unixtime` and 900 gives the time of the clock; and
    /// `zone.toml` with `date` and 600 gives the day of the clock. The planned zone shows each,
    /// and an add with no lifetime lives the default. A default lifetime past the largest one is
    /// a `500`.
    #[test]
    fn a_change_plans_with_the_settings_of_its_zone() {
        let (_dir, manager, _live) = serving();
        // 2027-01-15 in UTC.
        let clock = || 1_800_000_000;
        // Each key adds a name of its own, so each change acts on the zone that the one before
        // it changed.
        let planned = |key: &str| {
            let owner = format!("{key}.example.test.");
            let lists = zone::Lists {
                add: vec![zone::Sent {
                    item: zone::Add {
                        item: zone::Item::new(
                            Name::from_text(&owner).unwrap(),
                            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                        ),
                        lifetime: None,
                    },
                    text: format!("{owner} IN A 192.0.2.9"),
                }],
                ..zone::Lists::default()
            };
            let sent = submission_of("example-test", key, None, "op", lists);
            manager.submit_record_change(&sent, &|| 200, &|| true, &clock);
            let planned = PLANNED
                .with(|planned| planned.take())
                .expect("a planned zone");
            let name = Name::from_text(&owner).unwrap();
            let added = planned.holds().find(|record| record.name == name).unwrap();
            (planned.soa().serial, added.ttl.seconds())
        };
        assert_eq!(planned("k1"), (Serial::new(2), 3600), "the defaults");
        generation(
            &manager,
            "zones",
            crate::command::tests::replace(
                "server.toml",
                "[zones]\nserial = \"unixtime\"\ndefault_ttl = 900\n",
            ),
            100,
        );
        assert_eq!(planned("k2"), (Serial::new(1_800_000_000), 900), "[zones]");
        generation(
            &manager,
            "zone",
            meta("serial = \"date\"\ndefault_ttl = 600\n"),
            110,
        );
        assert_eq!(
            planned("k3"),
            (Serial::new(2_027_011_500), 600),
            "zone.toml"
        );
        let id = zone::ZoneId::new("example-test").unwrap();
        assert_eq!(default_lifetime(600, &id).map(|ttl| ttl.seconds()), Ok(600));
        assert!(matches!(
            default_lifetime(1 << 31, &id),
            Err(RecordChangeAnswer::Internal {
                rule: "internal",
                ..
            })
        ));
    }

    /// An NS set that a change adds with no lifetime takes the most specific key, as each level
    /// joins: `default_ttl` of `[zones]`, then of `zone.toml`, then `ns_ttl` of `[zones]`, which
    /// wins over `default_ttl` of `zone.toml`, then `ns_ttl` of `zone.toml`. An A record of the
    /// same change keeps the `default_ttl` in force at each level. Each change lands, and the
    /// published zone serves both sets at those lifetimes. The keys hold through a restart from the
    /// same roots, where the next change lands with them, and through a rollback to them from
    /// distinct values of the server and the zone.
    #[test]
    fn an_ns_add_takes_the_most_specific_key() {
        let (dir, manager, live) = serving();
        // Each key adds a delegation and an address of its own, so each change acts.
        let landed_at = |manager: &ConfigManager, live: &crate::live::Live, key: &str, now: i64| {
            let cut = format!("d-{key}.example.test.");
            let host = format!("a-{key}.example.test.");
            let add = |owner: &str, rdata: RData<'static>, text: String| zone::Sent {
                item: zone::Add {
                    item: zone::Item::new(Name::from_text(owner).unwrap(), rdata),
                    lifetime: None,
                },
                text,
            };
            let lists = zone::Lists {
                add: vec![
                    add(
                        &cut,
                        RData::Ns(Name::from_text("ns1.example.net.").unwrap()),
                        format!("{cut} IN NS ns1.example.net."),
                    ),
                    add(
                        &host,
                        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                        format!("{host} IN A 192.0.2.9"),
                    ),
                ],
                ..zone::Lists::default()
            };
            let sent = submission_of("example-test", key, None, "op", lists);
            let answered = answer(manager, &sent, now);
            assert!(landed(&answered), "{key}: {answered:?}");
            let snapshot = live.snapshot();
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| zone.id().as_str() == "example-test")
                .unwrap();
            let ttl_of = |owner: &str, rtype: dns_proto::RecordType| {
                let name = Name::from_text(owner).unwrap();
                zone.holds()
                    .find(|record| record.name == name && record.record_type() == rtype)
                    .map(|record| record.ttl.seconds())
            };
            (
                ttl_of(&cut, dns_proto::RecordType::NS),
                ttl_of(&host, dns_proto::RecordType::A),
            )
        };
        let server =
            |text: &str| crate::command::tests::replace("server.toml", &format!("[zones]\n{text}"));
        let at = |manager: &ConfigManager, key| landed_at(manager, &live, key, 300);
        assert_eq!(at(&manager, "k1"), (Some(3600), Some(3600)), "the defaults");
        generation(&manager, "zones-1", server("default_ttl = 900\n"), 100);
        assert_eq!(
            at(&manager, "k2"),
            (Some(900), Some(900)),
            "default_ttl of [zones]"
        );
        generation(&manager, "zone-1", meta("default_ttl = 600\n"), 110);
        assert_eq!(
            at(&manager, "k3"),
            (Some(600), Some(600)),
            "default_ttl of zone.toml"
        );
        generation(
            &manager,
            "zones-2",
            server("default_ttl = 900\nns_ttl = 86400\n"),
            120,
        );
        assert_eq!(
            at(&manager, "k4"),
            (Some(86400), Some(600)),
            "ns_ttl of [zones]"
        );
        generation(
            &manager,
            "zone-2",
            meta("default_ttl = 600\nns_ttl = 172800\n"),
            130,
        );
        let both = manager.generations().current().unwrap().unwrap();
        assert_eq!(
            at(&manager, "k5"),
            (Some(172_800), Some(600)),
            "ns_ttl of zone.toml"
        );
        drop(manager);

        // A restart from the same roots reads both keys again.
        let (manager, live, _) = crate::command::updates::tests::restarted(&dir);
        let at = |manager: &ConfigManager, key, now| landed_at(manager, &live, key, now);
        assert_eq!(
            at(&manager, "k6", 400),
            (Some(172_800), Some(600)),
            "restart"
        );
        // Distinct values of the server and the zone, then a rollback to the revision of both.
        generation(
            &manager,
            "zones-3",
            server("default_ttl = 1200\nns_ttl = 7200\n"),
            410,
        );
        generation(&manager, "zone-3", meta(""), 420);
        assert_eq!(at(&manager, "k7", 430), (Some(7200), Some(1200)), "after");
        // A rollback lists a zone whose journal holds changes past the files that it puts back,
        // so a change waits for its checkpoint. The settings that the next change of the zone
        // plans with are those of the revision of both keys again.
        generation(&manager, "back", Payload::Rollback { to: both }, 440);
        let snapshot = live.snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "example-test")
            .unwrap();
        let Ok((_, lifetimes)) = edit_settings(zone, &snapshot.server) else {
            panic!("settings");
        };
        assert_eq!(
            [dns_proto::RecordType::NS, dns_proto::RecordType::A]
                .map(|rtype| lifetimes.of(rtype).seconds()),
            [172_800, 600],
            "rollback"
        );
    }

    /// A refusal of a line on a zone that is not at its files changes no map of the zones at
    /// their files, so the reader finds the same view after it.
    #[test]
    fn a_refusal_of_a_line_builds_no_view() {
        let (_dir, manager, _live) = serving();
        let before = manager.zone_view().unwrap();
        let lists = one(zone::EditList::TurnOff, "gone.example.test.", 7);
        let sent = submission_of("example-test", "k1", None, "op", lists);
        assert_eq!(stored(answer(&manager, &sent, 100)).status, 422);
        assert!(std::sync::Arc::ptr_eq(
            &before,
            &manager.zone_view().unwrap()
        ));
    }

    /// The clock of the serial is read once under the lock, for a change that acts and for one in
    /// effect.
    #[test]
    fn the_clock_of_the_serial_is_read_once() {
        let (_dir, manager, _live) = serving();
        for (key, lists) in [
            ("k1", adds(1)),
            ("k2", one(zone::EditList::Add, "ns.example.test.", 1)),
        ] {
            let read = std::cell::Cell::new(0);
            let clock = || {
                read.set(read.get() + 1);
                100
            };
            let sent = submission_of("example-test", key, None, "op", lists);
            manager.submit_record_change(&sent, &|| 100, &|| true, &clock);
            assert_eq!(read.get(), 1, "{key}");
        }
    }

    /// A change that lands goes through the room and the checks across files. A clock before 1970
    /// is a `503` that stores nothing.
    #[test]
    fn a_change_that_lands_reaches_the_append() {
        let (_dir, manager, _live) = serving();
        let landing = submission_of(
            "example-test",
            "k1",
            None,
            "op",
            one(zone::EditList::Add, "new.example.test.", 9),
        );
        let late = match manager.submit_record_change(&landing, &|| 100, &|| true, &|| -1) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        assert!(
            matches!(&late, RecordChangeAnswer::Again { status: 503, detail, .. } if detail.contains("-1")),
            "{late:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&landing.key(), 100)
                .unwrap()
                .is_none()
        );
        let lands = answer(&manager, &landing, 110);
        assert!(landed(&lands), "{lands:?}");
    }

    /// A change that grows the zone past one master file is a stored `too-large`, and one that
    /// grows the set past the room waits for the checkpoints: a `503` with `Retry-After`, which
    /// stores nothing.
    #[test]
    fn the_room_of_a_change_is_held() {
        let (_dir, manager, _live) = serving();
        let growing = |key: &str| {
            submission_of(
                "example-test",
                key,
                None,
                "op",
                one(zone::EditList::Add, "new.example.test.", 9),
            )
        };
        manager.set_room_for_tests(1, u64::MAX);
        let file = stored(answer(&manager, &growing("k1"), 100));
        assert_eq!(
            (file.status, rule_of(&file)),
            (422, String::from("too-large"))
        );
        let value: serde_json::Value = serde_json::from_slice(&file.body).unwrap();
        let detail = value["detail"].as_str().unwrap();
        assert!(
            detail.contains("after this change") && !detail.contains("update"),
            "{detail}"
        );
        assert_eq!(
            stored(answer(&manager, &growing("k1"), 105)),
            file,
            "a repeat"
        );
        manager.set_room_for_tests(u64::MAX, 1);
        let set = answer(&manager, &growing("k2"), 110);
        assert!(
            matches!(
                set,
                RecordChangeAnswer::Again {
                    status: 503,
                    retry_after: Some(60),
                    ..
                }
            ),
            "{set:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&growing("k2").key(), 110)
                .unwrap()
                .is_none()
        );
    }

    /// A change that breaks a rule across files is a stored `cross-file`: the removal of the cut
    /// under a `[[forward]]` leaves the forward at a name of the zone.
    #[test]
    fn a_check_across_files_is_stored() {
        let (_dir, manager, _live) = serving();
        let ns = b"\x00\x02\x00\x01\x00\x00\x01\x2c\x00\x11\x02ns\x07example\x04test\x00";
        manager
            .submit_update(
                update(
                    "cut",
                    crate::command::updates::tests::update(ns, b"\x03sub"),
                ),
                100,
            )
            .unwrap();
        generation(
            &manager,
            "forward",
            crate::command::tests::replace(
                "server.toml",
                "[[forward]]\nsuffix = \"sub.example.test\"\nto = [\"192.0.2.53\"]\n",
            ),
            110,
        );
        let cut = zone::Lists {
            remove: vec![zone::Sent {
                item: zone::Item::new(
                    Name::from_text("sub.example.test.").unwrap(),
                    RData::Ns(Name::from_text("ns.example.test.").unwrap()),
                ),
                text: String::from("sub.example.test. IN NS ns.example.test."),
            }],
            ..zone::Lists::default()
        };
        let before = manager.zone_view().unwrap();
        let sent = submission_of("example-test", "k1", None, "op", cut);
        let refused = stored(answer(&manager, &sent, 120));
        assert_eq!(
            (refused.status, rule_of(&refused)),
            (422, String::from("cross-file"))
        );
        assert!(
            std::sync::Arc::ptr_eq(&before, &manager.zone_view().unwrap()),
            "a change that writes nothing builds no view"
        );
        assert_eq!(stored(answer(&manager, &sent, 130)), refused, "a repeat");
    }

    /// A set past the room notes the zones with updates due, stores nothing, and the same key
    /// goes on once a checkpoint of one frees its room.
    #[test]
    fn a_set_past_the_room_notes_the_zones_with_updates_due() {
        use crate::command::updates::tests::{add_room_zone, other_command};
        let (_dir, manager, live) = serving();
        add_room_zone(&manager);
        manager.submit_update(other_command("o1", 7), 150).unwrap();
        let other = zone::ZoneId::new("other-test").unwrap();
        let snapshot = live.load();
        let record = manager
            .recorded_generation(snapshot.revision)
            .unwrap()
            .unwrap();
        let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
        let bound = |id: &str| {
            let served = snapshot.zones.iter().find(|zone| zone.id().as_str() == id);
            served.unwrap().text_bound()
        };
        let size = |id: &str| {
            let path = std::path::PathBuf::from(format!("zones/{id}/records.zone"));
            let entry = record.manifest.iter().find(|entry| entry.path == path);
            entry.unwrap().bytes
        };
        // Room for the change with the other zone checkpointed, and none while it waits.
        let set = total - size("example-test") + bound("example-test") + 200;
        assert!(bound("other-test") - size("other-test") > 400);
        manager.set_room_for_tests(u64::MAX, set);
        let sent = submission_of(
            "example-test",
            "k1",
            None,
            "op",
            one(zone::EditList::Add, "new.example.test.", 9),
        );
        let waits = answer(&manager, &sent, 200);
        assert!(
            matches!(
                &waits,
                RecordChangeAnswer::Again { status: 503, retry_after: Some(60), detail, .. }
                    if detail.contains("This change of zone example-test needs that room")
            ),
            "{waits:?}"
        );
        assert!(
            manager.checkpoints.lock().unwrap().due.contains_key(&other),
            "the other zone is due"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
        manager
            .checkpoint(&other, crate::command::tests::by_hand(), 210)
            .unwrap();
        let goes = answer(&manager, &sent, 220);
        assert!(landed(&goes), "{goes:?}");
    }

    /// A bound of the text that drifted below the records that a change removes is a `503` that
    /// stores nothing, and the same key goes on once it is counted again.
    #[test]
    fn a_bound_that_drifted_is_counted_again() {
        let (_dir, manager, _live) = serving();
        manager
            .submit_update(update("u1", add("h1", 1)), 100)
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        manager.set_text_bound_for_tests(&id, 1);
        let sent = submission_of(
            "example-test",
            "k1",
            None,
            "op",
            one(zone::EditList::Remove, "h1.example.test.", 1),
        );
        let drifted = answer(&manager, &sent, 110);
        assert!(
            matches!(
                &drifted,
                RecordChangeAnswer::Again { status: 503, detail, .. }
                    if detail.contains("counted again at the next change")
            ),
            "{drifted:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 110)
                .unwrap()
                .is_none()
        );
        let goes = answer(&manager, &sent, 120);
        assert!(landed(&goes), "{goes:?}");
    }

    /// The checks across files read a held zone with its replay, as for an update: an MX at a name
    /// that only the replay of the unsettled `other.test` makes an alias is a stored `cross-file`,
    /// and an MX at its server goes on.
    #[test]
    fn a_change_reads_an_unsettled_zone_with_its_replay() {
        let (_dir, manager, _live) = crate::command::updates::tests::unsettled_alias();
        let mx = |key: &str, exchange: &str| {
            let item = zone::Item::new(
                Name::from_text("mx.example.test.").unwrap(),
                RData::Mx {
                    preference: 10,
                    exchange: Name::from_text(exchange).unwrap(),
                },
            );
            let lists = zone::Lists {
                add: vec![zone::Sent {
                    item: zone::Add {
                        item,
                        lifetime: None,
                    },
                    text: format!("mx.example.test. IN MX 10 {exchange}"),
                }],
                ..zone::Lists::default()
            };
            submission_of("example-test", key, None, "op", lists)
        };
        let refused = stored(answer(&manager, &mx("k1", "alias.other.test."), 300));
        let value: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(
            (refused.status, rule_of(&refused)),
            (422, String::from("cross-file"))
        );
        assert!(
            value["detail"].as_str().unwrap().contains("is an alias"),
            "{value}"
        );
        let goes = answer(&manager, &mx("k2", "ns.other.test."), 310);
        assert!(landed(&goes), "{goes:?}");
    }

    /// The start of a manager over `dir` and what its recovery did: the replay of the start
    /// publishes the zones, and a second recovery, which finds nothing more to decide, gives what
    /// the start passed over.
    fn started(
        dir: &tempfile::TempDir,
    ) -> (
        ConfigManager,
        std::sync::Arc<crate::live::Live>,
        crate::command::Recovered,
    ) {
        let (manager, live, _replayed) = crate::command::updates::tests::restarted(dir);
        let recovered = manager.recover(195).unwrap();
        (manager, live, recovered)
    }

    /// The start passes over each command at `received` that a row of a record change names, by
    /// the rows: a pending row and a settled one whose command stayed at `received`. Each stays as
    /// it is, is listed, and its zone owes a result. A command of the prefix with no row is no
    /// change of records: the generic recovery discards it. The start starts in every case.
    #[cfg(debug_assertions)]
    #[test]
    fn a_start_passes_over_a_change_of_records_by_its_row() {
        let (dir, manager, _live) = serving();
        let pending_row = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(pending_command) =
            start(&manager, &pending_row, 100, |_| pending())
        else {
            panic!("a new row");
        };
        let settled_row = submission("example-test", "k2", None, "op");
        let state::RecordStarted::New(settled_command) =
            start(&manager, &settled_row, 100, |_| pending())
        else {
            panic!("a new row");
        };
        // A settlement that committed with no state of its command, as a start can find it.
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE record_changes SET result = 'failed', outcomes = NULL, serial = NULL, \
                 status = 500, body = CAST('{}' AS BLOB), settled_at = 100 WHERE command = ?1",
                [settled_command.as_str()],
            )
            .unwrap();
        let orphan = settled_row.key().command([9; 16]).unwrap();
        {
            let connection = manager.control.lock_for_tests();
            connection
                .execute(
                    "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
                     generation, received_at, finished_at) \
                     VALUES (?1, NULL, 'api', 'op', 'orphan', 'received', NULL, NULL, 100, NULL)",
                    [orphan.as_str()],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
                    [orphan.as_str()],
                )
                .unwrap();
        }
        drop(manager);
        let (manager, _live, recovered) = started(&dir);
        let mut owed = recovered.owed_records.clone();
        owed.sort();
        let mut expected = vec![pending_command.clone(), settled_command.clone()];
        expected.sort();
        assert_eq!(owed, expected);
        for command in [&pending_command, &settled_command] {
            let row = manager.control.get(command).unwrap().unwrap();
            assert_eq!(row.state, tadoru_core::CommandState::Received, "{command}");
        }
        assert_eq!(
            manager.control.get(&orphan).unwrap().unwrap().state,
            tadoru_core::CommandState::Failed,
            "the orphan is decided"
        );
        let id = zone::ZoneId::new("example-test").unwrap();
        assert!(manager.owed_barrier(&id).is_some());
        assert!(
            manager
                .control
                .stored_record_change(&pending_row.key(), 200)
                .unwrap()
                .is_some(),
            "the pending row stays"
        );
    }

    /// Where the ledger cannot say which commands rows name, every command at `received` with no
    /// revision waits, a change of records with them, and the start starts.
    #[cfg(debug_assertions)]
    #[test]
    fn a_start_that_cannot_read_the_rows_decides_no_change() {
        use crate::command::updates::tests::{add, command as update};
        let (dir, manager, _live) = serving();
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(command) = start(&manager, &sent, 100, |_| pending()) else {
            panic!("a new row");
        };
        // A client update that the last run left at `received` too.
        crate::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true));
        manager
            .submit_update(update("u1", add("a", 1)), 110)
            .expect_err("the write fails");
        manager
            .control
            .lock_for_tests()
            .execute_batch("ALTER TABLE record_changes RENAME TO record_changes_gone")
            .unwrap();
        drop(manager);
        let (manager, live, recovered) = started(&dir);
        assert!(recovered.owed_records.is_empty());
        let mut waiting = recovered.waiting.clone();
        waiting.sort();
        let mut expected = vec![command.clone(), tadoru_core::CommandId::new("u1").unwrap()];
        expected.sort();
        assert_eq!(waiting, expected);
        assert_eq!(
            manager.control.get(&command).unwrap().unwrap().state,
            tadoru_core::CommandState::Received
        );
        let id = zone::ZoneId::new("example-test").unwrap();
        let (_, reason) = manager.owed_barrier(&id).expect("held");
        assert!(reason.contains("could not tell"), "{reason}");
        drop(live);
    }

    /// A zone that owes the result of a change of records, after a restart, takes no change of
    /// its journal: a client update is SERVFAIL with no row, another change of records and a
    /// repeat of the key are `503` `unsettled` with the command, and a checkpoint by hand and a
    /// freeze name the command that waits. Another zone goes on.
    #[test]
    fn a_zone_that_owes_a_result_takes_no_change() {
        let (dir, manager, _live) = serving();
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(owed) = start(&manager, &sent, 100, |_| pending()) else {
            panic!("a new row");
        };
        drop(manager);
        let (manager, _live, recovered) = started(&dir);
        assert_eq!(recovered.owed_records, std::slice::from_ref(&owed));
        let id = zone::ZoneId::new("example-test").unwrap();

        let refused = manager
            .submit_update(update("u1", add("a", 1)), 300)
            .expect_err("the zone owes a result");
        assert!(
            matches!(&refused, crate::UpdateFailed::Failed { reason } if reason.contains("owes the result")),
            "{refused}"
        );
        assert_eq!(refused.rcode(), dns_proto::Rcode::SERVFAIL);
        let u1 = tadoru_core::CommandId::new("u1").unwrap();
        assert!(manager.control.get(&u1).unwrap().is_none(), "no row");

        for key in ["k1", "k2"] {
            let answered = answer(&manager, &submission("example-test", key, None, "op"), 310);
            assert!(
                matches!(
                    &answered,
                    RecordChangeAnswer::Again {
                        status: 503,
                        rule: Some("unsettled"),
                        command: Some(command),
                        ..
                    } if *command == owed
                ),
                "{key}: {answered:?}"
            );
        }
        // The writers of the configuration of the zone, keyed or not, store no refusal.
        let keyed = CommandId::new("cp-1").unwrap();
        let checkpoint = manager
            .checkpoint_keyed(&id, keyed.clone(), crate::command::tests::by_hand(), 320)
            .expect_err("the zone owes a result");
        assert!(
            checkpoint.to_string().contains("owes the result"),
            "{checkpoint}"
        );
        assert!(manager.control.get(&keyed).unwrap().is_none(), "no row");
        let frozen = CommandId::new("freeze-1").unwrap();
        let freeze = manager
            .freeze_keyed(&id, frozen.clone(), crate::command::tests::by_hand(), 330)
            .expect_err("the zone owes a result");
        assert!(freeze.to_string().contains("owes the result"), "{freeze}");
        assert!(manager.control.get(&frozen).unwrap().is_none(), "no row");
        let thawed = CommandId::new("thaw-1").unwrap();
        let thaw = manager
            .thaw(
                &id,
                thawed.clone(),
                crate::command::tests::by_hand(),
                335,
                crate::command::thaw::ThawSerial::AsWritten,
            )
            .expect_err("the zone owes a result");
        assert!(thaw.to_string().contains("owes the result"), "{thaw}");
        assert!(manager.control.get(&thawed).unwrap().is_none(), "no row");
        // The tick passes the zone over with the same refusal, and the prune leaves it.
        manager.note_due_for_tests(&id);
        let ticked = manager.run_one_due_checkpoint(340, std::time::Instant::now(), false);
        assert!(
            matches!(&ticked, Some((zone, Err(error))) if zone == &id
                && error.to_string().contains("owes the result")),
            "{ticked:?}"
        );
        assert!(manager.prune_leaves_for_tests(&id));
        // Once the result is settled, the same key decides again: its refusal was kept nowhere.
        manager.owed.lock().unwrap().clear();
        let again = manager
            .checkpoint_keyed(&id, keyed, crate::command::tests::by_hand(), 350)
            .expect_err("the head is still held in this test");
        assert!(
            !matches!(again, crate::CommandError::AlreadyFailed { .. }),
            "{again}"
        );
        // The barrier holds this zone alone.
        let other = stored(answer(
            &manager,
            &submission("no-zone", "k3", None, "op"),
            340,
        ));
        assert_eq!(other.status, 404);
    }

    /// The tick asks the barrier of a zone before it reads the zone: an owed zone whose head is
    /// at its journal, and which the reading would drop as below its limits, is refused with the
    /// barrier, and its failure is kept.
    #[test]
    fn the_tick_asks_the_barrier_before_it_reads_the_zone() {
        let (_dir, manager, _live) = serving();
        first_journal(&manager);
        let id = zone::ZoneId::new("example-test").unwrap();
        assert!(matches!(
            manager.head(&id),
            Some(crate::command::updates::Head::At { .. })
        ));
        // With no barrier, the reading drops the entry, and the tick runs nothing.
        manager.note_due_for_tests(&id);
        assert!(
            manager
                .run_one_due_checkpoint(300, std::time::Instant::now(), false)
                .is_none()
        );
        manager.owed.lock().unwrap().insert(
            Some(id.clone()),
            crate::command::Owed::started(
                CommandId::new("rc-1").unwrap(),
                crate::command::Until::LaterBuild,
            ),
        );
        manager.note_due_for_tests(&id);
        let ticked = manager.run_one_due_checkpoint(310, std::time::Instant::now(), false);
        assert!(
            matches!(&ticked, Some((zone, Err(error))) if zone == &id
                && error.to_string().contains("owes the result")),
            "{ticked:?}"
        );
        assert!(manager.checkpoints.lock().unwrap().failed.contains_key(&id));
    }

    /// The health report names the result that a zone owes, with its command and the later
    /// build that settles it. A zone that owes and has no head is `unsettled` for it. A zone that
    /// is off keeps that state, and its reason says what it owes too.
    #[test]
    fn the_health_report_names_what_a_zone_owes() {
        use crate::command::updates::ZoneState;
        let (_dir, manager, live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let command = CommandId::new("rc-1").unwrap();
        manager.owed.lock().unwrap().insert(
            Some(id.clone()),
            crate::command::Owed::started(command.clone(), crate::command::Until::LaterBuild),
        );
        let owes = format!("owes the result of the change of records {command}");
        let state_of = |manager: &ConfigManager| {
            manager
                .zone_states(&live.snapshot())
                .into_iter()
                .find(|(zone, _, _)| zone == &id)
                .map(|(_, state, reason)| (state, reason.to_string()))
        };
        let Some((ZoneState::Unsettled, reason)) = state_of(&manager) else {
            panic!("{:?}", state_of(&manager));
        };
        assert!(
            reason.contains(&owes) && reason.contains("recovery of a later build"),
            "{reason}"
        );
        // At its files, the zone keeps that state, and its reason says what it owes too.
        manager.at_files.lock().unwrap().insert(
            id.clone(),
            std::sync::Arc::from("the files hold every update"),
        );
        let Some((ZoneState::AtFiles, reason)) = state_of(&manager) else {
            panic!("{:?}", state_of(&manager));
        };
        assert!(
            reason.contains("the files hold every update")
                && reason.contains(&owes)
                && reason.contains("recovery of a later build"),
            "{reason}"
        );
        // Stopped, likewise.
        let snapshot = live.snapshot();
        live.publish_zones(
            std::sync::Arc::new(
                snapshot
                    .zones
                    .with_stopped(&[(id.clone(), std::sync::Arc::from("the journal is lost"))]),
            ),
            |_| {},
        );
        let Some((ZoneState::Stopped, reason)) = state_of(&manager) else {
            panic!("{:?}", state_of(&manager));
        };
        assert!(
            reason.contains("the journal is lost")
                && reason.contains(&owes)
                && reason.contains("recovery of a later build"),
            "{reason}"
        );
        generation(&manager, "off", meta("enabled = false\n"), 200);
        let Some((ZoneState::Off, reason)) = state_of(&manager) else {
            panic!("{:?}", state_of(&manager));
        };
        assert!(
            reason.contains("turns the zone off") && reason.contains(&owes),
            "{reason}"
        );
    }

    /// An owed zone is held at what it serves after the replay of the start: its head is
    /// `Unsettled`, the health report names it, and it has no version. A generation that a start
    /// runs before the replay, as its reconcile does, and a later generation of another file each
    /// leave it held.
    #[test]
    fn an_owed_zone_stays_unsettled_through_generations() {
        use crate::command::updates::tests::{add, command as update, note};
        use crate::command::updates::{Head, ZoneState};
        let (dir, manager, _live) = serving();
        manager
            .submit_update(update("u1", add("a", 1)), 100)
            .unwrap();
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(_) = start(&manager, &sent, 110, |_| pending()) else {
            panic!("a new row");
        };
        drop(manager);
        let id = zone::ZoneId::new("example-test").unwrap();
        // The generation of the reconcile holds the zone before the replay does.
        let (manager, live, _replayed) =
            crate::command::updates::tests::restarted_with(&dir, |manager| {
                generation(manager, "reconcile", note(), 190);
                assert!(
                    matches!(manager.head(&id), Some(Head::Unsettled { .. })),
                    "{:?}",
                    manager.head(&id)
                );
            });
        let held = |manager: &ConfigManager, live: &crate::live::Live| {
            assert!(
                matches!(manager.head(&id), Some(Head::Unsettled { .. })),
                "{:?}",
                manager.head(&id)
            );
            let states = manager.zone_states(&live.snapshot());
            assert!(
                states
                    .iter()
                    .any(|(zone, state, _)| zone == &id && *state == ZoneState::Unsettled),
                "{states:?}"
            );
            assert_eq!(
                manager.zone_view().unwrap().records_version(&id),
                None,
                "no version"
            );
        };
        held(&manager, &live);
        // With no generation before it, the replay of the start holds the zone itself.
        drop(manager);
        let (manager, live, _replayed) = crate::command::updates::tests::restarted(&dir);
        held(&manager, &live);
        generation(
            &manager,
            "later",
            crate::Payload::CreateFile {
                path: std::path::PathBuf::from("notes/b.md"),
                content: String::from("b\n"),
            },
            300,
        );
        held(&manager, &live);
    }

    /// A pending command whose zone the ledger does not give is a row that does not read: the start
    /// holds every zone and stops every zone, so a client update of its zone is refused with no
    /// row.
    #[cfg(debug_assertions)]
    #[test]
    fn a_pending_command_with_no_zone_holds_every_zone() {
        use crate::command::updates::tests::{add, command as update};
        let (dir, manager, _live) = serving();
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(command) = start(&manager, &sent, 100, |_| pending()) else {
            panic!("a new row");
        };
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "DROP TRIGGER record_change_zone_stays_on_delete;
                 DELETE FROM command_zones WHERE command = '{command}';"
            ))
            .unwrap();
        drop(manager);
        let (manager, live, recovered) = started(&dir);
        assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
        let refused = manager
            .submit_update(update("u1", add("a", 1)), 300)
            .expect_err("every zone is held");
        assert!(refused.to_string().contains("does not read"), "{refused}");
        assert!(
            live.load()
                .zones
                .iter()
                .filter(|zone| zone.origin() == zone::Origin::Operator)
                .all(|zone| zone.stopped().is_some()),
            "every zone stops"
        );
        let u1 = tadoru_core::CommandId::new("u1").unwrap();
        assert!(manager.control.get(&u1).unwrap().is_none(), "no row");
    }

    /// A pending row at sequence 2 of `journal`.
    /// The id of the journal at `path`, from its header.
    pub(super) fn made_journal(path: &std::path::Path) -> [u8; 16] {
        let bytes = std::fs::read(path).unwrap();
        zone::journal::read(&bytes).unwrap().header.id.octets()
    }

    pub(super) fn pending_at(journal: [u8; 16]) -> state::RecordStart {
        let state::RecordStart::Pending { outcomes, .. } = pending() else {
            unreachable!("pending() is pending");
        };
        state::RecordStart::Pending {
            place: state::RecordPlace::new(state::JournalPlace {
                journal,
                sequence: 2,
            })
            .unwrap(),
            outcomes,
        }
    }

    /// An owed row holds its zone alone where the ledger gives that one zone for its command and
    /// the journal of its row is of that zone: by the ledger, or by the header of the file of the
    /// zone where the ledger does not know the journal. A change of another zone goes on. The row
    /// is at sequence 3, past the end of the journal and the transaction after it, so the start
    /// leaves it pending.
    #[test]
    fn an_owed_row_holds_its_zone_alone_where_the_ledger_agrees() {
        for header in [false, true] {
            let (dir, manager, _live) = serving();
            let (first, _) = first_journal(&manager);
            let journal = match header {
                false => first,
                true => {
                    header_only(
                        &dir,
                        "example-test",
                        [0x27; 16],
                        Some(zone::journal::Replacement::Cut {
                            at: 1,
                            from: zone::journal::JournalId::new(first),
                        }),
                    );
                    [0x27; 16]
                }
            };
            let sent = submission("example-test", "k1", None, "op");
            let state::RecordStart::Pending { outcomes, .. } = pending() else {
                unreachable!("pending() is pending");
            };
            let place = state::RecordPlace::new(state::JournalPlace {
                journal,
                sequence: 3,
            })
            .unwrap();
            let state::RecordStarted::New(command) = start(&manager, &sent, 110, |_| {
                state::RecordStart::Pending { place, outcomes }
            }) else {
                panic!("a new row");
            };
            drop(manager);
            let (manager, _live, recovered) = started(&dir);
            assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
            let id = zone::ZoneId::new("example-test").unwrap();
            assert!(manager.owed_barrier(&id).is_some(), "{header}");
            let other = stored(answer(
                &manager,
                &submission("no-zone", "k3", None, "op"),
                300,
            ));
            assert_eq!(other.status, 404, "{header}");
        }
    }

    /// An owed row whose zone the ledger gives wrong holds every zone, as owing its result, and so
    /// does one whose command the ledger gives two zones, which `state` reads as a row that does
    /// not read, and which holds every zone as such: an update of the zone of its journal is
    /// refused with no row, and so is a change of another zone.
    #[cfg(debug_assertions)]
    #[test]
    fn an_owed_row_whose_zone_the_ledger_gives_wrong_holds_every_zone() {
        use crate::command::updates::tests::{add, command as update};
        for (damage, held) in [
            (
                "DROP TRIGGER record_change_zone_stays_on_update;
                 UPDATE command_zones SET zone = 'other-test' WHERE command = '{command}';",
                "owes the result",
            ),
            (
                "DROP TRIGGER record_change_zone_stays_on_insert;
                 INSERT INTO command_zones (command, zone) VALUES ('{command}', 'other-test');",
                "does not read",
            ),
        ] {
            let (dir, manager, _live) = serving();
            let (first, _) = first_journal(&manager);
            let sent = submission("example-test", "k1", None, "op");
            let state::RecordStarted::New(command) =
                start(&manager, &sent, 110, |_| pending_at(first))
            else {
                panic!("a new row");
            };
            manager
                .control
                .lock_for_tests()
                .execute_batch(&damage.replace("{command}", command.as_str()))
                .unwrap();
            drop(manager);
            let (manager, _live, recovered) = started(&dir);
            assert_eq!(recovered.owed_records, std::slice::from_ref(&command));
            let refused = manager
                .submit_update(update("u2", add("b", 2)), 300)
                .expect_err("every zone is held");
            assert!(refused.to_string().contains(held), "{refused}");
            let u2 = tadoru_core::CommandId::new("u2").unwrap();
            assert!(manager.control.get(&u2).unwrap().is_none(), "no row");
            let other = answer(&manager, &submission("no-zone", "k3", None, "op"), 300);
            assert!(
                matches!(
                    &other,
                    RecordChangeAnswer::Again {
                        status: 503,
                        rule: Some("unsettled"),
                        ..
                    }
                ),
                "{other:?}"
            );
        }
    }

    /// A pending row whose whole frame is in the journal: the generic recovery passes it over, the
    /// replay serves the frame, and the start settles the row `applied` after it, so the zone takes
    /// the next update.
    #[test]
    fn a_pending_row_with_a_whole_frame_is_served_and_settled() {
        use crate::command::updates::tests::{add, command as update};
        let (dir, manager, live) = serving();
        manager
            .submit_update(update("u1", add("a", 1)), 100)
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let journal = match manager.head(&id) {
            Some(crate::command::updates::Head::At { place, .. }) => place.journal,
            other => panic!("{other:?}"),
        };
        let sent = submission("example-test", "k1", None, "op");
        let place = state::RecordPlace::new(state::JournalPlace {
            journal,
            sequence: 2,
        })
        .unwrap();
        let acted = state::RecordOutcome {
            list: state::RecordList::Add,
            acted: true,
        };
        let state::RecordStarted::New(command) =
            start(&manager, &sent, 110, |_| state::RecordStart::Pending {
                place,
                outcomes: state::RecordOutcomes::new(vec![acted], Serial::new(2)).unwrap(),
            })
        else {
            panic!("a new row");
        };
        // The frame of the change at its place, as the append writes it.
        let served = live.snapshot();
        let zone = served.zones.iter().find(|zone| zone.id() == &id).unwrap();
        let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(120);
        let ttl = dns_proto::Ttl::new(3600).unwrap();
        let Ok(zone::Edited::Applied { applied, .. }) = zone.edit(
            sent.change().edit(),
            zone::SerialScheme::Increment,
            zone::AddLifetimes::new(ttl),
            at,
        ) else {
            panic!("the change acts");
        };
        let frame = zone::journal::Transaction::change(
            2,
            (zone.soa().serial, applied.zone.soa().serial),
            120,
            super::super::updates::command_digest(&command),
            &applied.change,
        )
        .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        let (mut file, _) = crate::journal::Journal::open(&zones, &id).unwrap();
        file.append(&frame).unwrap();
        drop(file);
        drop(manager);
        let (manager, live, recovered) = started(&dir);
        assert!(recovered.owed_records.is_empty(), "{recovered:?}");
        let name = Name::from_text("h0.example.test.").unwrap();
        let snapshot = live.snapshot();
        let zone = snapshot.zones.iter().find(|zone| zone.id() == &id).unwrap();
        assert!(
            zone.holds().any(|record| record.name == name),
            "the frame is served"
        );
        assert!(matches!(
            manager.head(&id),
            Some(crate::command::updates::Head::At { place, .. })
                if place == state::JournalPlace { journal, sequence: 2 }
        ));
        assert_eq!(
            manager.control.get(&command).unwrap().unwrap().state,
            tadoru_core::CommandState::Activated
        );
        manager
            .submit_update(update("u2", add("b", 2)), 300)
            .unwrap();
    }

    /// A change that acts on a zone with no journal, past a quota, a pinned bound or the bound of
    /// the audit, is refused before its journal is made: no journal, no row of the key and no new
    /// version. A pending row of the zone pins, and holds the audit; settled `failed`, it is a
    /// journal row of the caller.
    #[cfg(debug_assertions)]
    #[test]
    fn a_change_past_a_bound_makes_no_journal() {
        let (dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let state::RecordStarted::New(command) = start(
            &manager,
            &submission("example-test", "p", None, "op"),
            100,
            |_| pending(),
        ) else {
            panic!("a new row");
        };
        let version = || manager.zone_view().unwrap().records_version(&id);
        let before = version();
        assert!(before.is_some());
        let refused = |key: &str, limits: state::RecordLimits| {
            let sent = submission("example-test", key, None, "op");
            let answered = match manager.submit_record_change_within(
                &sent,
                (&|| 200, &|| 200),
                &|| true,
                &limits,
            ) {
                RecordChangeOutcome::Answered(answer) => answer,
                RecordChangeOutcome::Abandoned => panic!("abandoned"),
            };
            assert!(
                !crate::command::updates::tests::journal(&dir).exists(),
                "{key}: no journal"
            );
            assert!(
                manager
                    .control
                    .stored_record_change(&sent.key(), 200)
                    .unwrap()
                    .is_none(),
                "{key}: no row"
            );
            assert_eq!(version(), before, "{key}: no new version");
            answered
        };
        let rule_status = |answer: &RecordChangeAnswer| match answer {
            RecordChangeAnswer::Again { status, rule, .. } => (*status, *rule),
            other => panic!("{other:?}"),
        };
        // Each bound of the audit by its time and by the words that name it.
        let audit_full = |answer: &RecordChangeAnswer, retry: Option<u64>, words: &str| {
            assert!(
                matches!(answer, RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("audit-full"),
                    retry_after,
                    detail,
                    ..
                } if *retry_after == retry && detail.contains(words)),
                "{answer:?}"
            );
        };
        let pinned_zone = state::RecordLimits {
            zone_pinned: quota(1),
            ..RECORD_LIMITS
        };
        audit_full(
            &refused("k1", pinned_zone),
            Some(AUDIT_RETRY),
            "of zone example-test that a reading still needs",
        );
        let pinned_server = state::RecordLimits {
            server_pinned: quota(1),
            ..RECORD_LIMITS
        };
        audit_full(
            &refused("k2", pinned_server),
            Some(AUDIT_RETRY),
            "of this server that a reading still needs",
        );
        let full = state::RecordLimits {
            audit_rows: quota(1),
            ..RECORD_LIMITS
        };
        // The start knows no time for a pending row, which leaves the audit only once it settles,
        // and the route fills in one tick.
        audit_full(
            &refused("k3", full),
            None,
            "the audit of the changes of records is full",
        );
        // Settled `failed`, the row is a journal row of its caller.
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE record_changes SET result = 'failed', outcomes = NULL, serial = NULL, \
                 status = 500, body = CAST('{}' AS BLOB), settled_at = 100 WHERE command = ?1",
                [command.as_str()],
            )
            .unwrap();
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET state = 'failed', problem = 'failed' WHERE id = ?1",
                [command.as_str()],
            )
            .unwrap();
        let caller = state::RecordLimits {
            caller_journal: quota(1),
            ..RECORD_LIMITS
        };
        assert_eq!(
            rule_status(&refused("k4", caller)),
            (429, Some("over-quota"))
        );
        // Within every bound, the change lands.
        let goes = answer(&manager, &submission("example-test", "k5", None, "op"), 210);
        assert!(landed(&goes), "{goes:?}");
    }

    /// The append is known to fit before any row: a sequence past the largest that the ledger
    /// keeps is a `500`, and a frame of a change writes.
    #[test]
    fn the_frame_of_a_change_is_known_to_fit_before_its_rows() {
        let change = zone::Change::default();
        assert_eq!(
            frame_fits(Some(1), (Serial::new(1), Serial::new(2)), 100, &change),
            Ok(())
        );
        for next in [None, Some(1 << 63)] {
            assert!(matches!(
                frame_fits(next, (Serial::new(1), Serial::new(2)), 100, &change),
                Err(RecordChangeAnswer::Internal {
                    rule: "internal",
                    ..
                })
            ));
        }
    }

    /// A change that landed: the stored `200` of a change applied.
    pub(in crate::command) fn landed(answer: &RecordChangeAnswer) -> bool {
        matches!(answer, RecordChangeAnswer::Stored(stored) if stored.status == 200
            && serde_json::from_slice::<serde_json::Value>(&stored.body)
                .is_ok_and(|body| body["result"] == "applied"))
    }

    /// A clock that gives `first` and then `second`, and panics at a third sample: the first
    /// before the lock of the applier, and the second under it. It keeps what it gave in `given`.
    fn two_samples<'a>(
        manager: &'a ConfigManager,
        (first, second): (i64, i64),
        given: &'a std::sync::Mutex<Vec<i64>>,
    ) -> impl Fn() -> i64 + 'a {
        move || {
            let mut given = given.lock().unwrap();
            let held = matches!(
                manager.applying.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            let time = match given.len() {
                0 => {
                    assert!(!held, "the first sample comes before the lock");
                    first
                }
                1 => {
                    assert!(held, "the second sample comes under the lock");
                    second
                }
                n => panic!("sample {n}: one more than the two"),
            };
            given.push(time);
            time
        }
    }

    /// `sent` under `limits`, with a clock that gives `first` before the lock and `second` under
    /// it, and the samples that it gave.
    fn sampled(
        manager: &ConfigManager,
        sent: &RecordSubmission,
        times: (i64, i64),
        limits: &state::RecordLimits,
    ) -> (RecordChangeAnswer, Vec<i64>) {
        let given = std::sync::Mutex::new(Vec::new());
        let clock = two_samples(manager, times, &given);
        let answered = match manager.submit_record_change_within(
            sent,
            (&clock, &|| times.1),
            &|| true,
            limits,
        ) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        drop(clock);
        (answered, given.into_inner().unwrap())
    }

    /// A request of a zone that owes nothing takes two samples of the clock: one for the lookup
    /// before the lock, and one right after the barrier for every step under the lock. Its row
    /// settles at the second. A try that settles at step 1 takes one more, before them.
    #[cfg(debug_assertions)]
    #[test]
    fn the_steps_under_the_lock_take_the_time_after_it() {
        let (_dir, manager, _live) = serving();
        let (early, late) = (1_000, 1_000 + state::RECORD_CHANGE_WINDOW + 100);
        let sent = submission("no-zone", "k1", None, "op");
        let (answered, given) = sampled(&manager, &sent, (early, late), &RECORD_LIMITS);
        assert_eq!(stored(answered).status, 404);
        assert_eq!(given, [early, late]);
        let settled: i64 = manager
            .control
            .lock_for_tests()
            .query_row("SELECT settled_at FROM record_changes", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(settled, late);
    }

    /// The barrier of an owed zone comes first under the lock, before the clock is read again.
    #[test]
    fn an_owed_zone_meets_the_barrier_before_the_clock() {
        let (_dir, manager, _live) = serving();
        let id = zone::ZoneId::new("example-test").unwrap();
        let owed = CommandId::new("rc-1").unwrap();
        manager.owed.lock().unwrap().insert(
            Some(id),
            crate::command::Owed::started(owed.clone(), crate::command::Until::LaterBuild),
        );
        let samples = std::sync::atomic::AtomicUsize::new(0);
        let clock = || {
            assert_eq!(
                samples.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                0,
                "one sample, before the lock"
            );
            100
        };
        let sent = submission("example-test", "k1", None, "op");
        let answered = match manager.submit_record_change(&sent, &clock, &|| true, &|| 100) {
            RecordChangeOutcome::Answered(answer) => answer,
            RecordChangeOutcome::Abandoned => panic!("abandoned"),
        };
        assert!(
            matches!(&answered, RecordChangeAnswer::Again {
                status: 503,
                rule: Some("unsettled"),
                command: Some(command),
                ..
            } if *command == owed),
            "{answered:?}"
        );
        assert_eq!(samples.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A change in effect already takes the two samples too, and its row settles at the second.
    #[cfg(debug_assertions)]
    #[test]
    fn an_unchanged_change_takes_the_time_after_the_lock() {
        let (_dir, manager, _live) = serving();
        let (early, late) = (1_000, 1_000 + state::RECORD_CHANGE_WINDOW + 100);
        let held = submission_of(
            "example-test",
            "k1",
            None,
            "op",
            one(zone::EditList::Add, "ns.example.test.", 1),
        );
        let (answered, given) = sampled(&manager, &held, (early, late), &RECORD_LIMITS);
        assert_eq!(stored(answered).status, 200);
        assert_eq!(given, [early, late]);
        let settled: i64 = manager
            .control
            .lock_for_tests()
            .query_row("SELECT settled_at FROM record_changes", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(settled, late);
    }

    /// The lookup under the lock takes the time after the lock, even where the clock stepped back
    /// across the end of the window of a row: the row that the lookup before the lock passed
    /// over answers, and no other row is stored.
    #[cfg(debug_assertions)]
    #[test]
    fn a_clock_that_steps_back_finds_the_row_under_the_lock() {
        let (_dir, manager, _live) = serving();
        let sent = submission("no-zone", "k1", None, "op");
        let first = stored(answer(&manager, &sent, 1_000));
        let past = 1_000 + state::RECORD_CHANGE_WINDOW + 100;
        let (answered, given) = sampled(&manager, &sent, (past, 1_010), &RECORD_LIMITS);
        assert_eq!(given, [past, 1_010]);
        assert_eq!(stored(answered), first);
        let rows: i64 = manager
            .control
            .lock_for_tests()
            .query_row("SELECT count(*) FROM record_changes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// The admission takes the time after the lock: a quota whose window ends while the request
    /// waits admits it, though the time before the lock was in the window.
    #[cfg(debug_assertions)]
    #[test]
    fn a_quota_whose_window_ends_during_the_wait_admits_the_change() {
        let (_dir, manager, _live) = serving();
        let state::RecordStarted::New(command) = start(
            &manager,
            &submission("example-test", "p", None, "op"),
            100,
            |_| pending(),
        ) else {
            panic!("a new row");
        };
        // Settled `failed`, the row is a journal row of its caller.
        manager
            .control
            .lock_for_tests()
            .execute_batch(&format!(
                "UPDATE record_changes SET result = 'failed', outcomes = NULL, serial = NULL, \
                 status = 500, body = CAST('{{}}' AS BLOB), settled_at = 100 \
                 WHERE command = '{command}';
                 UPDATE commands SET state = 'failed', problem = 'failed' WHERE id = '{command}';"
            ))
            .unwrap();
        let caller = state::RecordLimits {
            caller_journal: quota(1),
            ..RECORD_LIMITS
        };
        let sent = submission("example-test", "k1", None, "op");
        let inside = 200;
        let after = 100 + state::RECORD_CHANGE_WINDOW + 10;
        let (answered, given) = sampled(&manager, &sent, (inside, inside), &caller);
        assert_eq!(given, [inside, inside]);
        assert!(
            matches!(answered, RecordChangeAnswer::Again { status: 429, .. }),
            "{answered:?}"
        );
        let (answered, given) = sampled(&manager, &sent, (inside, after), &caller);
        assert_eq!(given, [inside, after]);
        assert!(landed(&answered), "{answered:?}");
    }

    /// A row that another writer of the ledger starts under the key between the lookup under the
    /// lock and the admission is held: a pending row answers `unsettled` with its command, a
    /// settled one answers as it is kept, and one of another request is `key-reused`. No journal
    /// and no other row is made.
    #[cfg(debug_assertions)]
    #[test]
    fn a_row_started_before_the_admission_is_held() {
        let other_body = state::AnswerBody::new(b"{}".to_vec()).unwrap();
        for case in ["pending", "settled", "reused"] {
            let (dir, manager, _live) = serving();
            crate::command::updates::tests::add_room_zone(&manager);
            manager
                .submit_update(update("u0", add("z", 9)), 100)
                .unwrap();
            let journal_path = journal(&dir);
            let bytes = std::fs::read(&journal_path).unwrap();
            let sent = submission("example-test", "k1", None, "op");
            let second = state::ControlStore::open(&dir.path().join("state")).unwrap();
            let started = std::rc::Rc::new(std::cell::RefCell::new(None));
            let kept = std::rc::Rc::clone(&started);
            let body = other_body.clone();
            let hooked_path = journal_path.clone();
            BEFORE_ADMISSION.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                    let first = match case {
                        "reused" => submission_of("example-test", "k1", None, "op", adds(2)),
                        _ => submission("example-test", "k1", None, "op"),
                    };
                    let row =
                        start_on(
                            &second,
                            manager,
                            &first,
                            (150, &RECORD_LIMITS),
                            |_| match case {
                                "settled" => state::RecordStart::NotHeld {
                                    problem: String::from("not held"),
                                    body,
                                },
                                _ => pending_at(made_journal(&hooked_path)),
                            },
                        );
                    kept.replace(Some(row));
                }));
            });
            let answered = answer(&manager, &sent, 200);
            let Some(state::RecordStarted::New(command)) = started.borrow_mut().take() else {
                panic!("{case}: the other writer started no row");
            };
            match case {
                "pending" => assert!(
                    matches!(&answered, RecordChangeAnswer::Again {
                        status: 503,
                        rule: Some("unsettled"),
                        command: Some(held),
                        ..
                    } if *held == command),
                    "{answered:?}"
                ),
                "settled" => assert_eq!(stored(answered).body, b"{}"),
                _ => assert!(
                    matches!(&answered, RecordChangeAnswer::KeyReused { command: held, .. }
                        if *held == command),
                    "{answered:?}"
                ),
            }
            assert_eq!(
                std::fs::read(&journal_path).unwrap(),
                bytes,
                "{case}: no frame"
            );
            let rows: i64 = manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM record_changes", [], |row| row.get(0))
                .unwrap();
            assert_eq!(rows, 1, "{case}: no other row");
            if case == "settled" {
                assert!(
                    manager
                        .owed_barrier(&zone::ZoneId::new("example-test").unwrap())
                        .is_none()
                );
                continue;
            }
            // The pending row of the other writer holds its zone at once: every writer of the
            // zone's journal meets the barrier with no row, and the other zone goes on.
            let id = zone::ZoneId::new("example-test").unwrap();
            let (owner, _) = manager.owed_barrier(&id).expect("the zone owes the result");
            assert_eq!(owner, Some(command.clone()));
            let refused = manager
                .submit_update(update("u1", add("a", 1)), 210)
                .expect_err("the zone owes a result");
            assert!(refused.to_string().contains("owes the result"), "{refused}");
            let freeze = manager
                .freeze(
                    &id,
                    CommandId::new("freeze-1").unwrap(),
                    crate::command::tests::by_hand(),
                    215,
                )
                .expect_err("the zone owes a result");
            assert!(freeze.to_string().contains("owes the result"), "{freeze}");
            let next = answer(&manager, &submission("example-test", "k2", None, "op"), 220);
            assert!(
                matches!(&next, RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("unsettled"),
                    command: Some(held),
                    ..
                } if *held == command),
                "{next:?}"
            );
            assert_eq!(std::fs::read(&journal_path).unwrap(), bytes, "no frame");
            manager
                .submit_update(crate::command::updates::tests::other_command("o1", 7), 230)
                .unwrap();
        }
    }

    /// A zone at its pinned bound is noted due for a checkpoint at the place where its journal
    /// stands, and the change makes no row and leaves the journal as it was. Within its bounds, a
    /// change of a zone with a journal lands.
    #[cfg(debug_assertions)]
    #[test]
    fn a_zone_at_its_pinned_bound_is_noted_due_at_its_journal() {
        let (dir, manager, _live) = serving();
        let (first, _) = first_journal(&manager);
        kept_n(&manager, 1, (first, 0));
        let id = zone::ZoneId::new("example-test").unwrap();
        manager.checkpoints.lock().unwrap().due.clear();
        let frames = std::fs::read(journal(&dir)).unwrap();
        // The head of this process goes after the bound reads the journal: the zone is noted due
        // at the place of the bound all the same.
        let gone = id.clone();
        let head = manager.head(&id).unwrap();
        BEFORE_ADMISSION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                manager.heads.lock().unwrap().remove(&gone);
            }));
        });
        let pinned = state::RecordLimits {
            zone_pinned: quota(1),
            ..RECORD_LIMITS
        };
        let sent = submission("example-test", "k1", None, "op");
        let answered =
            match manager.submit_record_change_within(&sent, (&|| 200, &|| 200), &|| true, &pinned)
            {
                RecordChangeOutcome::Answered(answer) => answer,
                RecordChangeOutcome::Abandoned => panic!("abandoned"),
            };
        assert!(
            matches!(
                &answered,
                RecordChangeAnswer::Again {
                    rule: Some("audit-full"),
                    ..
                }
            ),
            "{answered:?}"
        );
        let due = manager
            .checkpoints
            .lock()
            .unwrap()
            .due
            .get(&id)
            .map(|due| due.place);
        assert_eq!(
            due,
            Some(state::JournalPlace {
                journal: first,
                sequence: 1
            })
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), frames);
        assert_eq!(
            manager.head(&id),
            None,
            "the head went before the admission"
        );
        manager.set_head(&id, head);
        let goes = answer(&manager, &submission("example-test", "k2", None, "op"), 210);
        assert!(landed(&goes), "{goes:?}");
        assert!(
            std::fs::read(journal(&dir)).unwrap().len() > frames.len(),
            "the change is in the journal"
        );
    }

    /// A journal at the highest sequence that the ledger keeps takes no change: the next sequence
    /// is a `500` with no row, and the journal is as it was.
    #[test]
    fn a_journal_at_the_highest_sequence_takes_no_change() {
        let (dir, manager, _live) = serving();
        let (first, revision) = first_journal(&manager);
        let top = [0x29; 16];
        let base = u64::try_from(i64::MAX).unwrap();
        let cut = zone::journal::Replacement::Cut {
            at: base,
            from: zone::journal::JournalId::new(first),
        };
        manager
            .control
            .record_replacement(
                top,
                "example-test",
                base,
                [0; 32],
                revision,
                state::Replacement::Cut {
                    from: first,
                    at: base,
                },
                state::FreezeRead::Unread,
            )
            .unwrap();
        let zones = dir.path().join("state").join(crate::zones::DIR);
        std::fs::remove_file(journal(&dir)).unwrap();
        let header = zone::journal::Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: zone::journal::JournalId::new(top),
            base,
            base_checksum: [0; 32],
            replacement: Some(cut),
        };
        drop(crate::journal::Journal::create(&zones, &header).unwrap());
        drop(manager);
        let (manager, _live, _replayed) = restarted(&dir);
        let frames = std::fs::read(journal(&dir)).unwrap();
        let sent = submission("example-test", "k1", None, "op");
        let answered = answer(&manager, &sent, 200);
        assert!(
            matches!(&answered, RecordChangeAnswer::Internal { rule: "internal", detail }
                if detail.contains("the highest sequence that the ledger keeps")),
            "{answered:?}"
        );
        assert!(
            manager
                .control
                .stored_record_change(&sent.key(), 200)
                .unwrap()
                .is_none()
        );
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), frames);
    }

    /// A change that the engine applied with no line that acts is a defect: a `500` that stores
    /// nothing, known before the pending row.
    #[test]
    fn a_change_that_acts_on_no_line_is_refused_before_its_rows() {
        let in_effect = [(zone::EditList::Add, zone::Outcome::InEffect)];
        assert!(matches!(
            acting_outcomes(&in_effect, Serial::new(2)),
            Err(RecordChangeAnswer::Internal { rule: "internal", detail })
                if detail.contains("no line acts")
        ));
        let acted = [
            (zone::EditList::Add, zone::Outcome::InEffect),
            (zone::EditList::Add, zone::Outcome::Acted),
        ];
        let outcomes = acting_outcomes(&acted, Serial::new(2)).unwrap();
        assert_eq!(outcomes.serial(), 2);
        assert!(outcomes.lines()[1].acted);
    }

    /// A `429` names the quota that is full, whose subject is the caller, the zone or the server.
    #[test]
    fn a_quota_answer_names_its_subject() {
        for (quota, words) in [
            (state::RecordQuota::CallerJournal, "of this caller"),
            (state::RecordQuota::CallerQuiet, "of this caller"),
            (state::RecordQuota::ZoneJournal, "of this zone"),
            (state::RecordQuota::ServerJournal, "of this server"),
        ] {
            let answered = over_quota(state::RecordOverQuota {
                quota,
                retry_after: Some(5),
            });
            assert!(
                matches!(&answered, RecordChangeAnswer::Again {
                    status: 429,
                    rule: Some("over-quota"),
                    retry_after: Some(5),
                    detail,
                    ..
                } if detail.starts_with("the quota of") && detail.contains(words)
                    && detail.ends_with("is full in the window of 24 hours")),
                "{answered:?}"
            );
        }
    }
}
