//! The audit rows of the overrides of the signing, in the ledger: a person ends the hold of a zone,
//! or ends its signing, with no proof of the parent.
//!
//! The row goes in at `received` before any other write of the override, and it gets its end after
//! them, by the receipt that the part `serials` holds. It is no row of `commands`: a start fails
//! each one at `received` there, and the prune deletes the old ones. Nothing prunes a row here,
//! because each is one act of a person.
//!
//! The local state and the words that the person saw are written once. The result has a column of
//! its own, so a later look at the parent never stands for what the person decided on.

use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, params};
use tadoru_core::{CommandId, UnixSeconds};

use super::{ControlStore, Length, MAX_TEXT, truncated};
use crate::error::StoreError;
use crate::witness::{AuditState, apex_text};

/// Migration 25 of the ledger.
pub(super) const MIGRATION_25: &str = "
    -- One row per override of the signing. `shown` is the local state and `said` the words, as the
    -- person saw them. `result` is the answer of an applied one, and the problem of a failed one.
    -- `proofs` counts the writes of the end, so each of them changes a page and syncs the row.
    CREATE TABLE signing_overrides (
        audit       BLOB    PRIMARY KEY CHECK (length(audit) = 16),
        command     TEXT    NOT NULL UNIQUE CHECK (length(command) BETWEEN 1 AND 128),
        -- The apex in lowercased wire form.
        apex        BLOB    NOT NULL CHECK (length(apex) BETWEEN 1 AND 255),
        asked       TEXT    NOT NULL CHECK (asked IN ('serve', 'leave', 'delete')),
        actor       TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 4096),
        shown       TEXT    NOT NULL CHECK (length(CAST(shown AS BLOB)) <= 4096),
        said        TEXT    NOT NULL CHECK (length(CAST(said AS BLOB)) <= 4096),
        state       TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        result      TEXT    CHECK (result IS NULL OR length(CAST(result AS BLOB)) <= 4096),
        received_at INTEGER NOT NULL,
        settled_at  INTEGER,
        proofs      INTEGER NOT NULL DEFAULT 0 CHECK (proofs >= 0),
        CHECK ((state = 'received') = (settled_at IS NULL)),
        CHECK ((state IN ('applied', 'failed')) = (result IS NOT NULL))
    ) STRICT;
    -- One override at a time for each apex, and the rows that a start settles.
    CREATE UNIQUE INDEX signing_overrides_received ON signing_overrides (apex)
        WHERE state = 'received';
";

const COLUMNS: &str =
    "audit, command, apex, asked, actor, shown, said, state, result, received_at, settled_at";

/// What a person asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideWay {
    /// Serve the zone signed, and end its hold.
    Serve,
    /// End the signing of the apex.
    Leave,
    /// Delete the zone, whose source does not read, and end its signing.
    Delete,
}

impl OverrideWay {
    /// The word of the column.
    pub fn word(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Leave => "leave",
            Self::Delete => "delete",
        }
    }

    fn of_word(word: &str) -> Option<Self> {
        match word {
            "serve" => Some(Self::Serve),
            "leave" => Some(Self::Leave),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// An override to record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewOverride<'a> {
    /// The id of the row, which the receipt of the part `serials` names.
    pub audit: [u8; 16],
    pub command: &'a CommandId,
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    pub asked: OverrideWay,
    pub actor: &'a str,
    /// The local state and the words as the person saw them, of [`MAX_TEXT`] octets each at most.
    pub shown: &'a str,
    pub said: &'a str,
}

/// How an override ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideEnd<'a> {
    /// It was carried out, with the answer to a repeat of the command.
    Applied(&'a str),
    /// It was not carried out, for this problem.
    Failed(&'a str),
    /// Nothing proves what it did.
    Unknown,
}

impl<'a> OverrideEnd<'a> {
    fn parts(self) -> (AuditState, Option<&'a str>) {
        match self {
            Self::Applied(answer) => (AuditState::Applied, Some(answer)),
            Self::Failed(problem) => (AuditState::Failed, Some(problem)),
            Self::Unknown => (AuditState::Unknown, None),
        }
    }
}

/// An override as the ledger holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRow {
    pub audit: [u8; 16],
    pub command: CommandId,
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub asked: OverrideWay,
    pub actor: String,
    pub shown: String,
    pub said: String,
    pub state: AuditState,
    /// The answer of an applied one, or the problem of a failed one.
    pub result: Option<String>,
    pub received_at: UnixSeconds,
    /// `None` while the state is `received`.
    pub settled_at: Option<UnixSeconds>,
}

impl OverrideRow {
    /// The row as it went in, for [`ControlStore::end_override`].
    pub fn recorded(&self) -> NewOverride<'_> {
        NewOverride {
            audit: self.audit,
            command: &self.command,
            apex: &self.apex,
            asked: self.asked,
            actor: &self.actor,
            shown: &self.shown,
            said: &self.said,
        }
    }
}

impl ControlStore {
    /// Record `new` at `received`, at `now`. The store syncs it before it answers.
    ///
    /// # Errors
    ///
    /// [`StoreError::OverrideTaken`] for a command or an audit id that the ledger holds,
    /// [`StoreError::OverrideOpen`] while another override of the apex is at `received`, and
    /// [`StoreError::Refused`] for an apex that is no name and a text past [`MAX_TEXT`].
    pub fn record_override(
        &self,
        new: &NewOverride<'_>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        whole(new)?;
        self.queued(Length::Short, |transaction| {
            not_taken(transaction, new)?;
            let is_open: bool = transaction
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM signing_overrides
                         WHERE apex = ?1 AND state = 'received')",
                    [new.apex],
                    |row| row.get(0),
                )
                .map_err(|error| failed(&error))?;
            if is_open {
                return Err(StoreError::OverrideOpen {
                    apex: apex_text(new.apex).unwrap_or_default(),
                });
            }
            insert(transaction, new, now, None)
        })
    }

    /// Give the row of `new` the end `end` at `now`, and give the row that stands after it. A row
    /// that has its end keeps it. Where the first write left no row, this one makes it.
    ///
    /// It writes a page in each case, so its commit is a real one, and the sync of that commit
    /// proves the row. So a caller that deletes the receipt of the override calls this first.
    ///
    /// # Errors
    ///
    /// [`StoreError::OverrideTaken`] for a command or an audit id of another override, and
    /// [`StoreError::Refused`] as in [`ControlStore::record_override`].
    pub fn end_override(
        &self,
        new: &NewOverride<'_>,
        end: OverrideEnd<'_>,
        now: UnixSeconds,
    ) -> Result<OverrideRow, StoreError> {
        whole(new)?;
        self.queued(Length::Short, |transaction| {
            match stored(transaction, new.command)? {
                None => {
                    not_taken(transaction, new)?;
                    insert(transaction, new, now, Some(end))?;
                }
                Some(row)
                    if (row.audit, row.apex.as_slice(), row.asked)
                        != (new.audit, new.apex, new.asked) =>
                {
                    return Err(taken(new));
                }
                Some(_) => {
                    let (state, result) = end.parts();
                    // Each expression reads the row from before the statement.
                    transaction
                        .execute(
                            "UPDATE signing_overrides SET
                                 proofs = proofs + 1,
                                 state = CASE state WHEN 'received' THEN ?2 ELSE state END,
                                 result = CASE state WHEN 'received' THEN ?3 ELSE result END,
                                 settled_at =
                                     CASE state WHEN 'received' THEN ?4 ELSE settled_at END
                             WHERE command = ?1",
                            params![
                                new.command.as_str(),
                                state.label(),
                                result.map(|result| truncated(result, MAX_TEXT)),
                                now.value()
                            ],
                        )
                        .map_err(|error| failed(&error))?;
                }
            }
            stored(transaction, new.command)?.ok_or_else(|| {
                StoreError::unreadable("signing_overrides", new.command.as_str(), "no row")
            })
        })
    }

    /// The override of `command`, or `None`.
    ///
    /// # Errors
    ///
    /// A read that failed, and [`StoreError::Unreadable`] for a value that does not hold.
    pub fn signing_override(&self, command: &CommandId) -> Result<Option<OverrideRow>, StoreError> {
        stored(&self.lock(), command)
    }

    /// Each override at `received`, oldest first: what a start settles.
    ///
    /// # Errors
    ///
    /// As [`ControlStore::signing_override`].
    pub fn received_overrides(&self) -> Result<Vec<OverrideRow>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM signing_overrides WHERE state = 'received'
                 ORDER BY received_at, command"
            ))
            .map_err(|error| failed(&error))?;
        let mut rows = statement.query([]).map_err(|error| failed(&error))?;
        let mut found = Vec::new();
        while let Some(row) = rows.next().map_err(|error| failed(&error))? {
            found.push(read(row)?);
        }
        Ok(found)
    }
}

fn failed(error: &rusqlite::Error) -> StoreError {
    StoreError::failed("reading or writing an override of the signing", error)
}

fn taken(new: &NewOverride<'_>) -> StoreError {
    StoreError::OverrideTaken {
        command: new.command.to_string(),
    }
}

/// The checks of `new` that need no store.
fn whole(new: &NewOverride<'_>) -> Result<(), StoreError> {
    if apex_text(new.apex).is_none() {
        return Err(StoreError::refused(
            &"the apex of an override is no name in lowercased wire form",
        ));
    }
    if new.actor.is_empty() {
        return Err(StoreError::refused(&"an override names who asked for it"));
    }
    match [new.actor, new.shown, new.said]
        .iter()
        .any(|text| text.len() > MAX_TEXT)
    {
        true => Err(StoreError::refused(
            &"a text of an override is past its limit",
        )),
        false => Ok(()),
    }
}

/// Refuse a command or an audit id that a row has.
fn not_taken(transaction: &Transaction<'_>, new: &NewOverride<'_>) -> Result<(), StoreError> {
    let is_taken: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_overrides WHERE command = ?1 OR audit = ?2)",
            params![new.command.as_str(), new.audit],
            |row| row.get(0),
        )
        .map_err(|error| failed(&error))?;
    match is_taken {
        true => Err(taken(new)),
        false => Ok(()),
    }
}

fn insert(
    transaction: &Transaction<'_>,
    new: &NewOverride<'_>,
    now: UnixSeconds,
    end: Option<OverrideEnd<'_>>,
) -> Result<(), StoreError> {
    let (state, result) = end.map_or((AuditState::Received, None), OverrideEnd::parts);
    transaction
        .execute(
            &format!(
                "INSERT INTO signing_overrides ({COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
            ),
            params![
                new.audit,
                new.command.as_str(),
                new.apex,
                new.asked.word(),
                new.actor,
                new.shown,
                new.said,
                state.label(),
                result.map(|result| truncated(result, MAX_TEXT)),
                now.value(),
                end.map(|_| now.value()),
            ],
        )
        .map(drop)
        .map_err(|error| failed(&error))
}

fn stored(connection: &Connection, command: &CommandId) -> Result<Option<OverrideRow>, StoreError> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM signing_overrides WHERE command = ?1"),
            [command.as_str()],
            |row| Ok(read(row)),
        )
        .optional()
        .map_err(|error| failed(&error))?
        .transpose()
}

/// The row of [`COLUMNS`]. The step read it already, so an error of a value is damage.
fn read(row: &Row<'_>) -> Result<OverrideRow, StoreError> {
    let id: String = row.get(1).unwrap_or_else(|_| String::from("?"));
    let bad = |problem: &str| StoreError::unreadable("signing_overrides", id.clone(), problem);
    let text = |at: usize| {
        row.get::<_, String>(at)
            .map_err(|error| bad(&error.to_string()))
    };
    let state = AuditState::from_label(&text(7)?).ok_or_else(|| bad("an unknown state"))?;
    let result: Option<String> = row.get(8).map_err(|error| bad(&error.to_string()))?;
    let settled_at: Option<i64> = row.get(10).map_err(|error| bad(&error.to_string()))?;
    let has_result = matches!(state, AuditState::Applied | AuditState::Failed);
    if (state == AuditState::Received) == settled_at.is_some() || has_result != result.is_some() {
        return Err(bad("a state, a result and a time that do not agree"));
    }
    let apex: Vec<u8> = row.get(2).map_err(|error| bad(&error.to_string()))?;
    if apex_text(&apex).is_none() {
        return Err(bad("an apex that is no lowercased name in wire form"));
    }
    Ok(OverrideRow {
        audit: row.get(0).map_err(|_| bad("an id of another size"))?,
        command: CommandId::new(text(1)?).ok_or_else(|| bad("no id of a command"))?,
        apex,
        asked: OverrideWay::of_word(&text(3)?).ok_or_else(|| bad("an unknown word"))?,
        actor: text(4)?,
        shown: text(5)?,
        said: text(6)?,
        state,
        result,
        received_at: UnixSeconds::new(row.get(9).map_err(|error| bad(&error.to_string()))?),
        settled_at: settled_at.map(UnixSeconds::new),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
