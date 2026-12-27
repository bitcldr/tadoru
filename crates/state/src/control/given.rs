//! Who gave a command, in the columns that migration 27 adds to `commands`. The overrides of the
//! signing have the same columns.

use std::net::IpAddr;

use rusqlite::{OptionalExtension, Row, params};
use tadoru_core::{Acting, CommandId, WayIn};

use super::{ControlStore, MAX_TEXT, truncated};
use crate::error::StoreError;

/// Migration 27 of the ledger.
pub(super) const MIGRATION_27: &str = "
    ALTER TABLE commands ADD COLUMN actor_id TEXT;
    ALTER TABLE commands ADD COLUMN how TEXT;
    ALTER TABLE commands ADD COLUMN credential TEXT;
    ALTER TABLE commands ADD COLUMN client TEXT;
    ALTER TABLE commands ADD COLUMN actor_name TEXT;
";

/// The facts of an [`Acting`] as the columns of `commands` hold them.
pub(super) struct Facts<'a> {
    pub(super) id: &'a str,
    pub(super) name: String,
    pub(super) how: &'static str,
    pub(super) credential: Option<&'a str>,
    pub(super) client: Option<String>,
}

impl<'a> Facts<'a> {
    /// An identifier is never cut, because a cut one can name somebody else.
    pub(super) fn of(by: &'a Acting) -> Result<Self, StoreError> {
        if by.id().len() > MAX_TEXT || by.credential().is_some_and(|id| id.len() > MAX_TEXT) {
            return Err(StoreError::refused(
                &"an identifier of who gave a command is longer than the ledger holds",
            ));
        }
        Ok(Self {
            id: by.id(),
            name: truncated(by.name(), MAX_TEXT),
            how: by.how().label(),
            credential: by.credential(),
            client: by.client().map(|client| client.to_string()),
        })
    }
}

/// Who gave a command, as its row holds it. Each fact is `None` in a row from before its columns, and
/// where the row holds a word that this build does not know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Given {
    pub id: Option<String>,
    /// The name at that time.
    pub name: Option<String>,
    pub how: Option<WayIn>,
    pub credential: Option<String>,
    pub client: Option<IpAddr>,
}

impl Given {
    /// The columns of a row, in the order in which [`Given::of`] reads them.
    pub(super) const COLUMNS: &str = "actor_id, how, credential, client, actor_name";

    pub(super) fn of(row: &Row<'_>) -> rusqlite::Result<Self> {
        let how: Option<String> = row.get(1)?;
        let client: Option<String> = row.get(3)?;
        Ok(Self {
            id: row.get(0)?,
            name: row.get(4)?,
            how: how.and_then(|word| WayIn::from_label(&word)),
            credential: row.get(2)?,
            client: client.and_then(|text| text.parse().ok()),
        })
    }
}

impl ControlStore {
    /// Who gave the command `id`, or `None` where the ledger holds no row of it.
    ///
    /// A read of its own and no part of [`Recorded`]: the recovery of a start and the answer to a
    /// repeat do not need it, so nothing in these columns can stop them.
    pub fn given(&self, id: &CommandId) -> Result<Option<Given>, StoreError> {
        self.lock()
            .query_row(
                &format!("SELECT {} FROM commands WHERE id = ?1", Given::COLUMNS),
                params![id.as_str()],
                Given::of,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading who gave a command", &error))
    }
}
