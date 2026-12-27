//! The overrides of the signing as the audit lists them, in the order of the writes.
//!
//! A row here holds words and not the types of [`super::OverrideRow`], so a row of a later build is a
//! row of the page and never the end of it.

use rusqlite::{OptionalExtension as _, Row, params};
use tadoru_core::{CommandId, UnixSeconds, WayIn};

use super::clearing::NOBODY;
use super::{ControlStore, Given, MAX_AUDIT_ROWS};
use crate::error::StoreError;
use crate::witness::{AuditState, apex_text};

#[cfg(test)]
mod tests;

/// The columns of [`OverrideListed`], in the order in which [`read`] takes them.
const COLUMNS: &str = "rowid, command, apex, asked, state, result, received_at, actor, actor_id,
    actor_name, how, credential, client";

/// An override as the audit lists it. What the person saw is in [`ControlStore::override_seen`],
/// because that text can be long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideListed {
    /// The place in the order of the writes. It is no name: the name is `command`.
    pub place: i64,
    pub command: String,
    /// The apex as text, or `None` for one that does not read.
    pub apex: Option<String>,
    /// The word of what the person asked for.
    pub asked: String,
    /// The state, or `None` for a word that this build does not know.
    pub state: Option<AuditState>,
    /// The answer of an applied one, or the problem of a failed one.
    pub result: Option<String>,
    pub at: UnixSeconds,
    /// Who asked. A row from before the columns has the identifier alone.
    pub given: Given,
}

/// What the person of an override saw before they decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideSeen {
    /// What stood at the name.
    pub shown: String,
    /// What the way risks.
    pub said: String,
}

impl ControlStore {
    /// The overrides before the place `before`, the newest write first, at most `limit`.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub fn overrides_page(
        &self,
        before: i64,
        limit: usize,
    ) -> Result<Vec<OverrideListed>, StoreError> {
        let limit = i64::try_from(limit.min(MAX_AUDIT_ROWS)).unwrap_or(i64::MAX);
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM signing_overrides WHERE rowid < ?1
                 ORDER BY rowid DESC LIMIT ?2"
            ))
            .map_err(failed)?;
        let rows = statement
            .query_map(params![before, limit], read)
            .map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)
    }

    /// The override of `command` as the audit lists it, with what its person saw.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub fn override_seen(
        &self,
        command: &CommandId,
    ) -> Result<Option<(OverrideListed, OverrideSeen)>, StoreError> {
        self.lock()
            .query_row(
                &format!("SELECT {COLUMNS}, shown, said FROM signing_overrides WHERE command = ?1"),
                [command.as_str()],
                |row| {
                    let seen = OverrideSeen {
                        shown: row.get(13)?,
                        said: row.get(14)?,
                    };
                    Ok((read(row)?, seen))
                },
            )
            .optional()
            .map_err(failed)
    }
}

fn failed(error: rusqlite::Error) -> StoreError {
    StoreError::failed("reading the overrides of the signing", &error)
}

fn read(row: &Row<'_>) -> rusqlite::Result<OverrideListed> {
    let apex: Vec<u8> = row.get(2)?;
    let actor: String = row.get(7)?;
    let id: Option<String> = row.get(8)?;
    let how: Option<String> = row.get(10)?;
    let client: Option<String> = row.get(12)?;
    Ok(OverrideListed {
        place: row.get(0)?,
        command: row.get(1)?,
        apex: apex_text(&apex),
        asked: row.get(3)?,
        state: AuditState::from_label(&row.get::<_, String>(4)?),
        result: row.get(5)?,
        at: UnixSeconds::new(row.get(6)?),
        given: Given {
            // A clean-up of the audit took who asked.
            id: id.or_else(|| (actor != NOBODY).then_some(actor)),
            name: row.get(9)?,
            how: how.and_then(|word| WayIn::from_label(&word)),
            credential: row.get(11)?,
            client: client.and_then(|text| text.parse().ok()),
        },
    })
}
