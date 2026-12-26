//! The values before and after a change that its row keeps: a text that `config` makes, kept opaque
//! here, for a change that applied.
//!
//! They are written after the checks and before the stage, so a change that applied has them also
//! after a crash. A change that failed keeps none: they go in the write of its state, whichever write
//! that is.

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::CommandId;

use super::write::Length;
use super::{CommandState, ControlStore, not_a_record_change};
use crate::error::StoreError;

#[cfg(test)]
pub(super) mod tests;

/// The most bytes that the values of one change take in its row.
pub const MAX_VALUES_BYTES: usize = 65_536;

/// Migration 29 of the ledger. The bound is in the schema, so a copy of the part cannot bring a
/// longer text than a write can. A command takes its values with it when it goes.
pub(super) const MIGRATION_29: &str = "
    CREATE TABLE command_values (
        command TEXT PRIMARY KEY REFERENCES commands (id) ON DELETE CASCADE,
        content TEXT NOT NULL CHECK (length(CAST(content AS BLOB)) <= 65536)
    ) STRICT;
    CREATE TRIGGER command_values_of_a_failure
    AFTER UPDATE OF state ON commands WHEN NEW.state = 'failed'
    BEGIN
        DELETE FROM command_values WHERE command = NEW.id;
    END;
";

impl ControlStore {
    /// Write down the values that command `id` changes, once, while the command is at `received`. A
    /// record change has none.
    pub fn set_values(&self, id: &CommandId, content: &str) -> Result<(), StoreError> {
        not_a_record_change(id)?;
        let failed = |error| StoreError::failed("writing down the values of a change", &error);
        let written = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "INSERT INTO command_values (command, content)
                     SELECT id, ?2 FROM commands WHERE id = ?1 AND state = ?3
                     ON CONFLICT DO NOTHING",
                    params![id.as_str(), content, CommandState::Received.label()],
                )
                .map_err(failed)
        })?;
        match written {
            1 => Ok(()),
            _ => Err(StoreError::unreadable(
                "command_values",
                id.as_str(),
                "no such command at received, or its values are written already, and they are \
                 written once, from received",
            )),
        }
    }

    /// The values that command `id` changed, where it applied and its row keeps them.
    pub fn values_of(&self, id: &CommandId) -> Result<Option<String>, StoreError> {
        self.lock()
            .query_row(
                "SELECT content FROM command_values JOIN commands ON id = command
                 WHERE command = ?1 AND state = ?2",
                params![id.as_str(), CommandState::Activated.label()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading the values of a change", &error))
    }
}
