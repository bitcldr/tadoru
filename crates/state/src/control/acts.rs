//! The acts that change no file and no account, such as a flush of the cache: a row for each, written
//! before the act, and its end after it.
//!
//! The two writes are two transactions, and nothing is held between them: no lock of the part and no
//! place in the write queue. An act can wait for another writer of the same file. A crash between the
//! two leaves the row at `started`, which says that the act was about to run and that its end is not
//! known. A
//! start does not settle such a row, because it does not know the end either.

use std::net::IpAddr;

use rusqlite::params;
use tadoru_core::{Acting, UnixSeconds, WayIn};

use super::write::Length;
use super::{ControlStore, Facts, MAX_TEXT, truncated};
use crate::error::StoreError;

#[cfg(test)]
pub(super) mod tests;

/// Migration 28 of the ledger. The bounds are in the schema, so a copy of the part cannot bring a
/// longer text than a write can.
pub(super) const MIGRATION_28: &str = "
    CREATE TABLE acts (
        seq         INTEGER PRIMARY KEY AUTOINCREMENT,
        at          INTEGER NOT NULL,
        action      TEXT    NOT NULL CHECK (length(CAST(action AS BLOB)) BETWEEN 1 AND 64),
        object      TEXT    CHECK (length(CAST(object AS BLOB)) <= 4096),
        detail      TEXT    CHECK (length(CAST(detail AS BLOB)) <= 4096),
        outcome     TEXT    NOT NULL CHECK (outcome IN ('started', 'done', 'failed')),
        problem     TEXT    CHECK (length(CAST(problem AS BLOB)) <= 4096),
        finished_at INTEGER,
        actor       TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) <= 4096),
        actor_name  TEXT    NOT NULL CHECK (length(CAST(actor_name AS BLOB)) <= 4096),
        how         TEXT    NOT NULL CHECK (length(CAST(how AS BLOB)) <= 64),
        credential  TEXT    CHECK (length(CAST(credential AS BLOB)) <= 4096),
        client      TEXT    CHECK (length(CAST(client AS BLOB)) <= 64),
        CHECK ((outcome = 'started') = (finished_at IS NULL)),
        CHECK (problem IS NULL OR outcome = 'failed')
    ) STRICT;
    CREATE INDEX acts_by_time ON acts (at);
";

const _: () = assert!(MAX_TEXT <= 4096, "the bound of the schema of `acts`");

/// What was done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActAction {
    BlockingOff,
    BlockingOn,
    ListRefresh,
    ListAccept,
    CacheFlush,
    SecretSet,
    SecretClear,
    TsigAdd,
    TsigRemove,
    TransferIdentity,
    LogRedact,
    ClockResume,
    ZoneRefresh,
    AuditPruned,
}

impl ActAction {
    pub const ALL: [Self; 14] = [
        Self::BlockingOff,
        Self::BlockingOn,
        Self::ListRefresh,
        Self::ListAccept,
        Self::CacheFlush,
        Self::SecretSet,
        Self::SecretClear,
        Self::TsigAdd,
        Self::TsigRemove,
        Self::TransferIdentity,
        Self::LogRedact,
        Self::ClockResume,
        Self::ZoneRefresh,
        Self::AuditPruned,
    ];

    /// The word that the ledger holds.
    pub const fn label(self) -> &'static str {
        match self {
            Self::BlockingOff => "blocking-off",
            Self::BlockingOn => "blocking-on",
            Self::ListRefresh => "list-refresh",
            Self::ListAccept => "list-accept",
            Self::CacheFlush => "cache-flush",
            Self::SecretSet => "secret-set",
            Self::SecretClear => "secret-clear",
            Self::TsigAdd => "tsig-add",
            Self::TsigRemove => "tsig-remove",
            Self::TransferIdentity => "transfer-identity",
            Self::LogRedact => "log-redact",
            Self::ClockResume => "clock-resume",
            Self::ZoneRefresh => "zone-refresh",
            Self::AuditPruned => "audit-pruned",
        }
    }

    /// The switch of blocking alone runs without its row: a full disk must not stop a person who
    /// repairs the DNS of the house.
    const fn runs_without_a_row(self) -> bool {
        matches!(self, Self::BlockingOff | Self::BlockingOn)
    }
}

/// An act that is about to run.
#[derive(Debug, Clone, Copy)]
pub struct NewAct<'a> {
    pub action: ActAction,
    /// What it acts on, by a name that is no secret.
    pub object: Option<&'a str>,
    /// More about it, with no secret and no value that a person asked to hide.
    pub detail: Option<&'a str>,
    pub by: &'a Acting,
    pub now: UnixSeconds,
}

/// The row of an act that began.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[must_use = "an act that ended gets its end"]
pub struct ActId(i64);

/// How an act ended, as its row holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActOutcome {
    /// The server was about to run it, and its end is not known. A crash can come before the act.
    Started,
    Done {
        at: UnixSeconds,
    },
    Failed {
        at: UnixSeconds,
        problem: String,
    },
}

/// A row of the acts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    pub seq: i64,
    pub at: UnixSeconds,
    /// The word of the row, which a later build can have written.
    pub action: String,
    pub object: Option<String>,
    pub detail: Option<String>,
    pub outcome: ActOutcome,
    pub actor: String,
    pub actor_name: String,
    /// `None` for a word that this build does not know.
    pub how: Option<WayIn>,
    pub credential: Option<String>,
    pub client: Option<IpAddr>,
}

impl ControlStore {
    /// Write the row of an act before it runs.
    ///
    /// Where this gives an error, the act must not run. `Ok(None)` is for the switch of blocking
    /// alone: its row could not be written, a line at `ERROR` says so, and it runs.
    pub fn begin_act(&self, act: &NewAct<'_>) -> Result<Option<ActId>, StoreError> {
        match self.act_begun(act) {
            Ok(id) => Ok(Some(id)),
            Err(error) if act.action.runs_without_a_row() => {
                tracing::error!(
                    target: "state::audit",
                    action = act.action.label(),
                    actor = truncated(act.by.id(), 128),
                    %error,
                    "the audit has no row of this act, because the row could not be written"
                );
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn act_begun(&self, act: &NewAct<'_>) -> Result<ActId, StoreError> {
        let facts = Facts::of(act.by)?;
        if act.object.is_some_and(|object| object.len() > MAX_TEXT) {
            return Err(StoreError::refused(
                &"the name of what an act changes is longer than the ledger holds",
            ));
        }
        self.queued(Length::Short, |transaction| {
            super::hooks::act_fails(&self.path)?;
            transaction
                .execute(
                    "INSERT INTO acts
                       (at, action, object, detail, outcome, actor, actor_name, how, credential,
                        client)
                     VALUES (?1, ?2, ?3, ?4, 'started', ?5, ?6, ?7, ?8, ?9)",
                    params![
                        act.now.value(),
                        act.action.label(),
                        act.object,
                        act.detail.map(|detail| truncated(detail, MAX_TEXT)),
                        facts.id,
                        facts.name,
                        facts.how,
                        facts.credential,
                        facts.client,
                    ],
                )
                .map_err(|error| StoreError::failed("recording an act", &error))?;
            Ok(ActId(transaction.last_insert_rowid()))
        })
    }

    /// Write the end of an act that is known to have ended: `Ok`, or the reason why it failed. An act
    /// whose end nobody knows gets none, and its row stays at `started`.
    ///
    /// `Ok` can bring the object, for an act that knows it only at its end, such as the pin of a new
    /// identity. A row that has an object keeps it.
    ///
    /// The act is over, so an error here takes nothing back. The caller logs it.
    pub fn end_act(
        &self,
        id: ActId,
        ended: Result<Option<&str>, &str>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let (outcome, object, problem) = match ended {
            Ok(object) => ("done", object, None),
            Err(problem) => ("failed", None, Some(truncated(problem, MAX_TEXT))),
        };
        if object.is_some_and(|object| object.len() > MAX_TEXT) {
            return Err(StoreError::refused(
                &"the name of what an act changes is longer than the ledger holds",
            ));
        }
        self.queued(Length::Short, |transaction| {
            super::hooks::act_fails(&self.path)?;
            transaction
                .execute(
                    "UPDATE acts SET outcome = ?2, problem = ?3, finished_at = ?4,
                                     object = COALESCE(object, ?5)
                     WHERE seq = ?1 AND outcome = 'started'",
                    params![id.0, outcome, problem, now.value(), object],
                )
                .map(drop)
                .map_err(|error| StoreError::failed("recording the end of an act", &error))
        })
    }

    /// The acts, newest first, at most `limit`.
    pub fn acts(&self, limit: usize) -> Result<Vec<Act>, StoreError> {
        self.acts_page(None, limit, None)
    }

    /// The acts before the row `before`, the newest write first, at most `limit`. With `only`, the acts
    /// of these actions alone.
    pub fn acts_page(
        &self,
        before: Option<i64>,
        limit: usize,
        only: Option<&[ActAction]>,
    ) -> Result<Vec<Act>, StoreError> {
        if only.is_some_and(<[_]>::is_empty) {
            return Ok(Vec::new());
        }
        // The words, each between two spaces. No word holds a space.
        let only = only.map(|only| {
            let words = only.iter().map(|action| format!(" {} ", action.label()));
            words.collect::<String>()
        });
        let failed = |error| StoreError::failed("reading the acts", &error);
        let limit = i64::try_from(limit.min(super::MAX_AUDIT_ROWS)).unwrap_or(i64::MAX);
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT seq, at, action, object, detail, outcome, problem, finished_at, actor,
                        actor_name, how, credential, client
                 FROM acts
                 WHERE seq < ?1 AND (?3 IS NULL OR instr(?3, ' ' || action || ' ') > 0)
                 ORDER BY seq DESC LIMIT ?2",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map(params![before.unwrap_or(i64::MAX), limit, only], |row| {
                let outcome: String = row.get(5)?;
                let ended: Option<i64> = row.get(7)?;
                let outcome = match (outcome.as_str(), ended.map(UnixSeconds::new)) {
                    ("done", Some(at)) => ActOutcome::Done { at },
                    ("failed", Some(at)) => ActOutcome::Failed {
                        at,
                        problem: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    },
                    // The schema holds no other word and no end without its time.
                    _ => ActOutcome::Started,
                };
                let how: String = row.get(10)?;
                let client: Option<String> = row.get(12)?;
                Ok(Act {
                    seq: row.get(0)?,
                    at: UnixSeconds::new(row.get(1)?),
                    action: row.get(2)?,
                    object: row.get(3)?,
                    detail: row.get(4)?,
                    outcome,
                    actor: row.get(8)?,
                    actor_name: row.get(9)?,
                    how: WayIn::from_label(&how),
                    credential: row.get(11)?,
                    client: client.and_then(|text| text.parse().ok()),
                })
            })
            .map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)
    }
}
