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
use tadoru_core::rights::{Level, Section, Touched};
use tadoru_core::{Revision, UnixSeconds};

use dns_proto::Serial;
use tadoru_core::CommandId;

#[cfg(test)]
mod crashes;
#[cfg(test)]
mod imports;
#[cfg(all(test, debug_assertions))]
mod rights_tests;
pub(in crate::command::journal) mod settle;
mod signed;

#[cfg(test)]
pub(in crate::command) use super::hooks::owed::{LEDGER_FAILS, TRIED_UNDER_LOCK};
#[cfg(test)]
use super::hooks::submit::{BEFORE_ADMISSION, PLANNED};
#[cfg(test)]
pub(in crate::command) use super::hooks::submit::{CRASH_AFTER, FAULT, Fault};
// Only the tests with debug assertions name it.
#[cfg(all(test, debug_assertions))]
use super::hooks::submit::BeforeAdmission;
pub(in crate::command) use settle::Barrier;

pub(in crate::command) use settle::OwedResult;
pub(in crate::command) use settle::{Settled, settled_words};
pub(in crate::command) use signed::RecordsEnd;

/// The answer of a server that stops.
fn stopping() -> RecordChangeAnswer {
    RecordChangeAnswer::Again {
        status: 503,
        rule: Some("stopping"),
        detail: String::from(
            "the server is stopping and took no change. Send it again once the server is back",
        ),
        retry_after: None,
        command: None,
    }
}

/// A step of a landing after which a test makes the process crash. A build without the hooks
/// crashes at none.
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

use super::hooks;
use super::record_answer::{self, Repeat, Stored};
use super::record_change::{self, QuotaScope, RecordSubmission, RecordWork};
use super::updates::{Head, Writing};
use crate::command::ZonesHandle;
use crate::command::applying::{Applying, Purpose};
use crate::command::secondaries::Journalless;
use crate::command::signing::turn::{FirstTime, InRuns, NoPass, NotRun, Turn, Waiter};
use crate::command::{ConfigManager, Shut};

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
        revision: Revision::new(revision),
        zone: change.zone().as_str(),
        user: submission.user(),
        by: submission.acting(),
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
    /// `403` `not-permitted`, which stores nothing and counts against no quota: the word of the request
    /// does not allow `missing`. The key stays as it was.
    NotAllowed { missing: Touched },
}

/// The answer of a word that was asked for a zone and does not allow the change.
fn unasked(error: &crate::CommandError) -> RecordChangeAnswer {
    match error {
        crate::CommandError::NotAllowed { missing } => RecordChangeAnswer::NotAllowed {
            missing: missing.clone(),
        },
        crate::CommandError::TooLate => RecordChangeAnswer::Again {
            status: 503,
            rule: Some("out-of-time"),
            detail: error.to_string(),
            retry_after: None,
            command: None,
        },
        // An origin that does not fit its word is a fault of the code of this server.
        other => RecordChangeAnswer::Internal {
            rule: "internal",
            detail: other.to_string(),
        },
    }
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
/// [`ZonesHandle::record_repeat`] share this one rule.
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
                                        docs/server/troubleshooting.md says what to do.";

/// The detail of a refusal of the checks across the files, for an account that cannot view each part of
/// the configuration.
pub const CROSS_FILE_WITHHELD: &str = "The records do not fit the rest of the configuration, for a \
                                       reason that reads a part of it that this account cannot \
                                       view. An account that can view all of it reads the reason in \
                                       the audit of the changes of records.";

/// The detail of `unsettled` where an earlier change holds every zone, for an account that cannot view
/// each part of the configuration.
pub const OWED_WITHHELD: &str = "An earlier change has not settled, and it holds every zone, so no \
                                 change of records goes in until the server settles it. An account \
                                 that can view every part of the configuration reads which one.";

/// The detail of the `500` of a change of records that stopped inside the server: it can have
/// landed, so the client sends the same key again, which answers what it did.
pub const PANICKED: &str = "the change stopped inside the server, and it can have landed. Send it \
                            again with the same Idempotency-Key, or read the records of the zone";

/// What the repeat lookup before the lock gives a route that asks it alone, as where every place
/// among the writers is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordRepeat {
    /// A settled row of the same caller answers: its stored answer, or `key-reused`. Or the word of
    /// the request does not allow the change, which ends it too.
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

impl Refusal {
    /// The refusal of a rule on the zone after the change, which no line alone causes.
    fn of_the_zone(rule: &'static str, detail: String) -> Self {
        Self {
            rule,
            status: 422,
            detail,
            line: None,
        }
    }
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
        let record = match self.recorded_generation(Revision::new(revision)) {
            Ok(Some(record)) => record,
            Ok(None) => {
                return Err(again(format!(
                    "the record of revision {revision} does not read"
                )));
            }
            Err(error) => return Err(again(error.to_string())),
        };
        let mut bases = state::JournalBases::new(Revision::new(revision));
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
                .join(crate::ZONES_DIR)
                .join(id.as_str())
                .join(zone_store::journal::FILE);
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
                Ok(_) => match crate::command::prune::journal_prune::read_header(
                    &self.roots.state.path.join(crate::ZONES_DIR),
                    id,
                ) {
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
                .chain_of_zone(id, Revision::new(revision), marks, listed, header.as_ref())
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
                    let named = zone_store::journal::chain::named_by(header.as_ref());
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
}

impl ZonesHandle<'_> {
    /// The one entry point of [`crate::command::Payload::RecordChange`], up to step 12. A repeat of a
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
        self,
        submission: &RecordSubmission,
        clock: &dyn Fn() -> UnixSeconds,
        wanted: &dyn Fn() -> bool,
        serial_now: &dyn Fn() -> UnixSeconds,
    ) -> RecordChangeOutcome {
        self.manager.submit_record_change_within(
            submission,
            (&|| clock().value(), &|| serial_now().value()),
            wanted,
            &RECORD_LIMITS,
        )
    }
}

impl ConfigManager {
    /// [`ZonesHandle::submit_record_change`] under the quotas `limits`, so a test reaches one.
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
        let applying = self.hold_for(Purpose::Memory);
        let locked = applying.as_ref().ok().map(|held| held.locked());
        let held = self.hold_left(&submission.key(), locked);
        tracing::error!(zone = %submission.change().zone(), held, "a change of records stopped inside the server, which holds what it can have left until the next start");
        drop(applying);
        RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from(PANICKED),
        }
    }

    /// Hold what the change of `key` can have left, as [`ConfigManager::quarantine`] says, and say what
    /// it holds. `locked` is the turn of the caller, where it has one.
    fn hold_left(
        &self,
        key: &state::RecordKey,
        locked: Option<crate::command::Locked<'_>>,
    ) -> &'static str {
        match self.control.record_change_of(key) {
            Ok(Some(row)) => match row.result() {
                // The next write of the zone or the next minute ends it.
                state::RecordResult::Pending { .. }
                    if locked.is_some_and(|held| held.unsettled().has_write(row.command())) =>
                {
                    "nothing, because the signed version of the zone ends it"
                }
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
        }
    }

    /// The steps of [`ZonesHandle::submit_record_change`], under the quotas `limits`.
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
        let by = submission.by();
        // The word of the request, for the zone that it names and for the zone of the row of its key,
        // before either says anything.
        if let Err(refused) = self.ask_zone(&by, change.zone()) {
            return answered(unasked(&refused));
        }
        let lookup = |now: i64| {
            self.control
                .stored_record_change(&submission.key(), UnixSeconds::new(now))
        };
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
                if let Some(refused) = self.row_unasked(&by, row.as_ref(), caller) {
                    return answered(refused);
                }
                if let Some(answer) = before_the_lock(row.as_ref(), caller, fingerprint) {
                    return answered(answer);
                }
            }
        }
        let time = FirstTime::default();
        let serial_now = || time.or(serial_now);
        let done = self.write_in_turns(Waiter::COMMAND, &InRuns::default(), |held, turn| {
            let applying = match self.hold_by(held, Purpose::Write) {
                Ok(applying) => applying,
                Err(shut @ Shut::NotSettled { .. }) => {
                    let words = crate::command::CommandError::from(shut).to_string();
                    return answered(RecordChangeAnswer::again(words));
                }
                Err(Shut::Stopping) => return answered(stopping()),
            };
            let clocks: (_, &dyn Fn() -> i64) = (clock, &serial_now);
            self.record_change_held((&applying, turn), submission, clocks, wanted, limits)
        });
        done.unwrap_or_else(|error| {
            answered(match error {
                NotRun::NoPass(NoPass::Stopping) => stopping(),
                error => {
                    let why = error.to_string();
                    RecordChangeAnswer::again(signed::no_version(change.zone(), &why))
                }
            })
        })
    }

    /// One turn of [`Self::submit_record_change_once`], under the lock.
    fn record_change_held(
        &self,
        (applying, turn): (&Applying<'_>, &Turn<'_>),
        submission: &RecordSubmission,
        (clock, serial_now): (&dyn Fn() -> i64, &dyn Fn() -> i64),
        wanted: &dyn Fn() -> bool,
        limits: &state::RecordLimits,
    ) -> RecordChangeOutcome {
        let answered = RecordChangeOutcome::Answered;
        let change = submission.change();
        let caller = change.caller().as_str();
        let by = submission.by();
        let lookup = |now: i64| {
            self.control
                .stored_record_change(&submission.key(), UnixSeconds::new(now))
        };
        // The age of the rights at the lock. It counts for a new change alone, below.
        let in_time = crate::command::touched::in_time(&by.1);
        // The zone again, now that nothing moves: its id can have another name since. Before the try of
        // what the zone owes, so a refused request settles nothing.
        if let Err(refused) = self.ask_zone(&by, change.zone()) {
            return answered(unasked(&refused));
        }
        // The row of the key too, for one that came while the request waited. A word for every zone
        // needs no look at it. A ledger that fails says so at the lookup below.
        let section = Touched::Section(Section::Zones, Level::Modify);
        if !by.1.allows(&section)
            && let Ok(row) = lookup(clock())
            && let Some(refused) = self.row_unasked(&by, row.as_ref(), caller)
        {
            return answered(refused);
        }
        // Step 1, first under the lock: a zone that owes the result of a change of records tries
        // it, at the clock of the request, and takes no change where it stays owed. A
        // pending row that a start left waits for a start.
        match applying.locked().write_barrier(change.zone(), clock) {
            Barrier::Open => {}
            // An entry that holds every zone names a command of any zone.
            Barrier::Owed { .. }
                if self.owes_for_every_zone()
                    && !crate::command::parts::views_every_file(&by.1) =>
            {
                return answered(RecordChangeAnswer::Again {
                    status: 503,
                    rule: Some("unsettled"),
                    detail: String::from(OWED_WITHHELD),
                    retry_after: None,
                    command: None,
                });
            }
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
            Barrier::Waits { reason } => {
                return answered(RecordChangeAnswer::again(signed::no_version(
                    change.zone(),
                    &reason,
                )));
            }
            // A secondary takes no change for as long as it is one, and no try ran: step 5
            // refuses it, and keeps the refusal under its key, as for a stub.
            Barrier::Kind { .. } => {}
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
                if let Some(answer) = applying.locked().locked_repeat(row.as_ref(), submission) {
                    return answered(answer);
                }
            }
        }
        // A new change whose rights got too old in the wait. A repeat had its answer above.
        if let Err(late) = in_time {
            return answered(unasked(&late));
        }
        // Step 4.
        let Some(published) = self.live.as_ref().map(|live| live.snapshot()) else {
            return answered(RecordChangeAnswer::again("no configuration is published"));
        };
        if published.revision == settings::live::Live::NOTHING_PUBLISHED {
            return answered(RecordChangeAnswer::again(
                "no configuration is published yet",
            ));
        }
        let id = change.zone();
        let store = |refusal: Refusal| {
            answered(applying.locked().store_refusal(
                submission,
                (published.revision.value(), limits),
                refusal,
                now,
            ))
        };
        // Step 5. A stub zone is held, and of another kind: its records are on its servers. A
        // secondary is too: its records come from its primaries alone. So is a catalog zone,
        // whose records the server builds.
        if let Some(kind) = Journalless::in_snapshot(&published, id) {
            return store(Refusal {
                rule: "kind",
                status: 422,
                detail: kind.reason(id),
                line: None,
            });
        }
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
                // The view of this turn: the barrier can have served a write since the last one.
                let Some(version) = applying
                    .locked()
                    .built_view()
                    .and_then(|view| view.records_version(id))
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
        match self.listed_unanchored(id, published.revision.value()) {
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
        if let Err(failure) = self.remake_missing(applying, Writing::RecordChange, id) {
            return answered(RecordChangeAnswer::again(failure.to_string()));
        }
        let held = match self.held_replays(applying, Writing::RecordChange, id) {
            Ok(held) => held,
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
        };
        let lost = std::cell::Cell::new(false);
        let bound = match self.bound_reading(id, published.revision.value(), &lost) {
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
            // The serial that the clients get. The records of a signed zone have another one.
            Ok(zone::Edited::Unchanged { outcomes, .. }) => {
                let outcomes = match effect(&outcomes, zone.served_soa().serial) {
                    Ok(outcomes) => outcomes,
                    Err(answer) => return answered(answer),
                };
                let Some(version) = applying
                    .locked()
                    .built_view()
                    .and_then(|view| view.records_version(id))
                else {
                    return answered(RecordChangeAnswer::again(format!(
                        "the version of the records of zone {id} is not known now"
                    )));
                };
                return answered(applying.locked().store_unchanged(
                    submission,
                    (published.revision.value(), limits),
                    (outcomes, &version),
                    now,
                ));
            }
            Ok(zone::Edited::Applied { applied, outcomes }) => {
                hooks::submit::planned(&applied.zone);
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
        // that no serial can take is a `503` that keeps nothing. The row of a signed zone counts the
        // serial of its versions, so the serial of its records moves by the scheme alone.
        let is_signed = applying.locked().is_signed(zone);
        let judged = match is_signed {
            true => Ok((*applied, crate::command::witness::Written::Unjudged)),
            false => (applying.locked()).judge_writer(zone, *applied, scheme, (serial_at, now)),
        };
        let (applied, written) = match judged {
            Ok(judged) => judged,
            Err(reason) => return answered(RecordChangeAnswer::again(reason)),
        };
        // Step 10: the room for the checkpoint, then the checks across files.
        let carried = match applying.locked().room_after(
            id,
            (zone, &applied.zone),
            &applied.change,
            &published,
        ) {
            Err(failure) => return answered(RecordChangeAnswer::again(failure.to_string())),
            Ok((_, Some(crate::command::zone_files::room::NoRoom::File(reason)))) => {
                return store(Refusal {
                    rule: "too-large",
                    status: 422,
                    detail: reason,
                    line: None,
                });
            }
            Ok((_, Some(crate::command::zone_files::room::NoRoom::Set { reason, due }))) => {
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
        // The set with a signed version is judged once its signatures are made.
        let set = match is_signed {
            true => Err(held),
            false => {
                let zones = match self.set_with(&published, held, applied.zone.clone()) {
                    Ok(zones) => zones,
                    Err(super::updates::UpdateFailed::Refused { reason, .. }) => {
                        return store(Refusal::of_the_zone("cross-file", reason));
                    }
                    Err(failure) => {
                        return answered(RecordChangeAnswer::again(failure.to_string()));
                    }
                };
                // The list of each zone, decided as an update decides it, before anything of the
                // change is written (`command/witness/lists.rs`).
                let publish = crate::command::witness::lists::PublishedAs::Journal {
                    id,
                    base: zone,
                    change: &applied.change,
                };
                Ok(applying.locked().listed(zones, publish))
            }
        };
        // Step 12: every bound of a row that writes a journal, before the journal is made, so a
        // change past one makes no journal (step 13). The start stays the authority. The bases
        // are read once for the request, under the lock, for the admission and for the start of
        // its row.
        let bases = match self.journal_bases(published.revision.value()) {
            Ok(bases) => bases,
            Err(answer) => return answered(answer),
        };
        hooks::submit::before_admission(self);
        let place = match &bound {
            super::updates::Bound::Journal(open) => Some(open.place()),
            super::updates::Bound::None => None,
        };
        if let Some(answer) = applying.locked().admit_journal_row(
            submission,
            (published.revision.value(), limits),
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
        let (zones, emptied) = match set {
            Ok(set) => set,
            Err(held) => {
                let write = signed::SignedRecords {
                    submission,
                    limits,
                    bases: &bases,
                    outcomes,
                    published: &published,
                    before: zone,
                    applied,
                    scheme,
                    journal: bound,
                    held,
                    carried,
                    now,
                };
                return match applying.locked().land_signed(live, turn, write) {
                    Ok(answer) => answered(answer),
                    Err(refusal) => store(refusal),
                };
            }
        };
        answered(applying.locked().land(settle::Landing {
            submission,
            within: (published.revision.value(), limits),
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
}

impl crate::command::Locked<'_> {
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
            UnixSeconds::new(now),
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
        // A check across the files can name any zone. The row keeps its reason.
        let told = match refusal.rule {
            "cross-file" if !crate::command::parts::views_every_file(&submission.by().1) => {
                CROSS_FILE_WITHHELD
            }
            _ => refusal.detail.as_str(),
        };
        let body_for = |command: &CommandId| {
            record_answer::problem_body(refusal.rule, refusal.status, told, command, line.as_ref())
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
        hooks::submit::before_admission(self);
        let started = self.control.start_record_change(
            &request,
            limits,
            &bases,
            UnixSeconds::new(now),
            |command| {
                let body = body(command).unwrap_or_else(|| stand_in.clone());
                kept.replace(Some(body.clone()));
                make(body)
            },
        );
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
                matches!(owed, crate::command::Owed::Started {
                    command,
                    until: crate::command::Until::LaterBuild,
                } if command.as_str().starts_with(&prefix))
            })
    }
}

impl ZonesHandle<'_> {
    /// The answer that the row of the key of `submission` gives now, read whatever the bound of the
    /// lookups: its stored answer, `key-reused`, `unsettled` for a row still pending, or the answer
    /// of a ledger that does not answer, which says "send it again" where it can. `None` only where
    /// the ledger says that the key has no row. The merge of a file asks it before it answers a
    /// refusal of the file, which depends on the apex of the zone now, so a settled row of an exact
    /// retry is never hidden behind a parse. It writes nothing and holds nothing.
    pub fn record_answer_now(
        self,
        submission: &RecordSubmission,
        now: UnixSeconds,
    ) -> Option<RecordChangeAnswer> {
        let change = submission.change();
        let (caller, by) = (change.caller().as_str(), submission.by());
        if let Err(refused) = self.manager.ask_zone(&by, change.zone()) {
            return Some(unasked(&refused));
        }
        match self
            .manager
            .control
            .stored_record_change(&submission.key(), now)
        {
            Err(error) => Some(store_answer(&error)),
            Ok(row) => self
                .manager
                .row_unasked(&by, row.as_ref(), caller)
                .or_else(|| answer_of(repeat_of(row.as_ref(), caller, change.fingerprint()))),
        }
    }

    /// The repeat lookup before the lock, alone, for a route that asks it before it takes a place
    /// among the writers, and again where every place is taken: a settled row of the same caller
    /// and request answers, and another request under the key is `key-reused`. Anything else goes
    /// on to the lock, where [`ZonesHandle::submit_record_change`] looks again, so this writes
    /// nothing and holds nothing.
    pub fn record_repeat(self, submission: &RecordSubmission, now: UnixSeconds) -> RecordRepeat {
        let change = submission.change();
        let (caller, by) = (change.caller().as_str(), submission.by());
        if let Err(refused) = self.manager.ask_zone(&by, change.zone()) {
            return RecordRepeat::Settled(unasked(&refused));
        }
        let Ok(row) = self
            .manager
            .control
            .stored_record_change(&submission.key(), now)
        else {
            return RecordRepeat::Continue;
        };
        if let Some(refused) = self.manager.row_unasked(&by, row.as_ref(), caller) {
            return RecordRepeat::Settled(refused);
        }
        match before_the_lock(row.as_ref(), caller, change.fingerprint()) {
            Some(answer) => RecordRepeat::Settled(answer),
            None => RecordRepeat::Continue,
        }
    }
}

impl ConfigManager {
    /// The refusal of `row`, the row of the key, where the word of `by` does not allow the change that
    /// it keeps, or `None`. A row of another caller shows nothing of itself, so nothing is asked for it.
    fn row_unasked(
        &self,
        by: &crate::command::By,
        row: Option<&state::RecordChange>,
        caller: &str,
    ) -> Option<RecordChangeAnswer> {
        let row = row.filter(|row| row.caller() == caller)?;
        self.ask_record_row(by, row)
            .err()
            .map(|refused| unasked(&refused))
    }
}

impl crate::command::Locked<'_> {
    /// The answer of a repeat of `row` under the lock, for the change of `submission`, where the
    /// request does not go on. A pending row, of this request or of another under the same key,
    /// which another writer of the ledger started, holds its zone as owing its result
    /// (`Owed::Started`) before the answer, so no writer of the zone's journal passes it until a
    /// start decides it. A zone that owes a result already keeps it. A row that the open work of this
    /// process ends holds nothing, whatever zone the request names.
    ///
    /// The word of the request is asked for the zone of the row first, whatever way led to the row, so
    /// a refused request holds nothing and hears nothing of it.
    fn locked_repeat(
        &self,
        row: Option<&state::RecordChange>,
        submission: &RecordSubmission,
    ) -> Option<RecordChangeAnswer> {
        let change = submission.change();
        if let Some(refused) = self.row_unasked(&submission.by(), row, change.caller().as_str()) {
            return Some(refused);
        }
        if let Some(row) = row
            && let state::RecordResult::Pending { place, .. } = row.result()
            && !self.unsettled().has_write(row.command())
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
    server: &settings::server::Server,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::command) mod tests;
