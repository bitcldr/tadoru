//! The commands as the audit lists them: one page of narrow rows, in the order of the writes.
//!
//! A row here holds words and not the types of [`super::Recorded`], so a row of an older or a later
//! build is a row of the page and never the end of it. No read here gives a row that lost its words
//! ([`super::clearing`]).

use rusqlite::{OptionalExtension, params};
use tadoru_core::{CommandId, Revision, UnixSeconds, WayIn};

use super::{ControlStore, Given, MAX_AUDIT_ROWS};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// The columns of [`CommandRow`] after its place, in the order in which [`read`] takes them. The start of a
/// rollover by a person has no act, and its row is told by the table that its text begins with. A
/// change that made a revision is none of these, whatever its text holds.
const COLUMNS: &str = "id, revision, origin, actor, summary, state, problem, received_at,
    signing_act IS NOT NULL OR origin = 'signing'
        OR (revision IS NULL AND ifnull(substr(changes, 1, 14) = '[signing_keys]', 0)),
    actor_id, actor_name, how, credential, client";

/// A command as the audit lists it. What it changed is in [`ControlStore::changes_of`], because that
/// text can be long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRow {
    /// The place in the order of the writes: in a page of the revisions the number of the revision, and
    /// the row in each other read. SQLite can give the row of a deleted one again, so this is no name.
    /// The name is `id`.
    pub place: i64,
    pub id: CommandId,
    pub revision: Option<u64>,
    /// The word of the origin, which this build can fail to know.
    pub origin: String,
    /// Who or what inside the origin: a name, a node or a zone.
    pub actor: Option<String>,
    pub summary: String,
    /// The word of the state.
    pub state: String,
    pub problem: Option<String>,
    pub at: UnixSeconds,
    /// Whether it changed the keys of a signed zone with no revision: by the act of a person, by the start
    /// of a rollover that a person asked for, or by the server for itself.
    pub keys: bool,
    pub given: Given,
}

impl ControlStore {
    /// The commands before the place `before`, the newest write first, at most `limit`. With
    /// `revisions`, those that made a revision alone, by their numbers. So the read passes no other row, and its
    /// places say nothing of how many there are.
    pub fn commands_page(
        &self,
        before: Option<i64>,
        limit: usize,
        revisions: bool,
    ) -> Result<Vec<CommandRow>, StoreError> {
        let failed = |error| StoreError::failed("reading a page of the commands", &error);
        let limit = i64::try_from(limit.min(MAX_AUDIT_ROWS)).unwrap_or(i64::MAX);
        let connection = self.lock();
        let mut statement = connection.prepare(&page_query(revisions)).map_err(failed)?;
        let rows = statement
            .query_map(params![before.unwrap_or(i64::MAX), limit], read)
            .map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)
    }

    /// The command `id` as the audit lists it.
    pub fn command_row(&self, id: &CommandId) -> Result<Option<CommandRow>, StoreError> {
        self.lock()
            .query_row(
                &format!(
                    "SELECT rowid, {COLUMNS} FROM commands WHERE id = ?1 AND cleared_at IS NULL"
                ),
                params![id.as_str()],
                read,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a command", &error))
    }

    /// The command that made `revision`, as the audit lists it.
    pub fn command_row_of(&self, revision: Revision) -> Result<Option<CommandRow>, StoreError> {
        let Ok(revision) = i64::try_from(revision.value()) else {
            return Ok(None);
        };
        self.lock()
            .query_row(
                &format!(
                    "SELECT rowid, {COLUMNS} FROM commands
                     WHERE revision = ?1 AND cleared_at IS NULL"
                ),
                params![revision],
                read,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading the command of a revision", &error))
    }

    /// What the revision of command `id` changed, as its row holds it. `None` for a command that made
    /// no revision, whose column can hold something else.
    pub fn changes_of(&self, id: &CommandId) -> Result<Option<String>, StoreError> {
        self.lock()
            .query_row(
                "SELECT changes FROM commands WHERE id = ?1 AND revision IS NOT NULL
                   AND cleared_at IS NULL",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(|error| StoreError::failed("reading what a change changed", &error))
    }
}

/// The query of [`ControlStore::commands_page`]. The named index holds no cleared row, so a page costs what
/// it holds, however many rows below it lost their words.
fn page_query(revisions: bool) -> String {
    let (place, index) = if revisions {
        ("revision", "commands_words_by_revision")
    } else {
        ("rowid", "commands_words_by_row")
    };
    format!(
        "SELECT {place}, {COLUMNS} FROM commands INDEXED BY {index}
         WHERE {place} < ?1 AND cleared_at IS NULL
         ORDER BY {place} DESC LIMIT ?2"
    )
}

fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<CommandRow> {
    let id: String = row.get(1)?;
    let how: Option<String> = row.get(12)?;
    let client: Option<String> = row.get(14)?;
    Ok(CommandRow {
        place: row.get(0)?,
        id: CommandId::new(&id).ok_or_else(|| {
            let problem = "an id of a command that does not read";
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                problem.into(),
            )
        })?,
        revision: row
            .get::<_, Option<i64>>(2)?
            .and_then(|revision| u64::try_from(revision).ok()),
        origin: row.get(3)?,
        actor: row.get(4)?,
        summary: row.get(5)?,
        state: row.get(6)?,
        problem: row.get(7)?,
        at: UnixSeconds::new(row.get(8)?),
        keys: row.get(9)?,
        given: Given {
            id: row.get(10)?,
            name: row.get(11)?,
            how: how.and_then(|word| WayIn::from_label(&word)),
            credential: row.get(13)?,
            client: client.and_then(|text| text.parse().ok()),
        },
    })
}
