//! The records of the ACME challenges in the ledger, as their rows of `acme_records` read.

use rusqlite::{OptionalExtension, params};
use tadoru_core::{CommandId, CommandState};

use super::{ControlStore, Recorded, row_to_recorded};
use crate::error::StoreError;

/// What a command of the record of an ACME challenge does, as the ledger keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeAction {
    /// It adds the record.
    Add,
    /// It removes the record that the command `add` added.
    Remove { add: CommandId },
}

/// The entry of a command of the record of an ACME challenge, which the ledger writes with its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeEntry {
    pub action: AcmeAction,
    /// The SHA-256 of the zone, the owner and the value of the record, which an add and each
    /// removal of it share. The proof of a removal compares it.
    pub digest: [u8; 32],
}

/// An add of an ACME record that the ledger holds, from [`ControlStore::held_adds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAdd {
    pub id: CommandId,
    /// The state of its command. Only an `activated` add proves a removal.
    pub state: CommandState,
    /// Its record in words, or `None` for a row from before migration 8.
    pub record: Option<AcmeTxt>,
}

/// The record of an ACME command in words, as the ledger keeps it beside its entry: the id of the
/// zone, the owner in text, and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeTxt {
    pub zone: String,
    pub owner: String,
    pub value: String,
}

impl ControlStore {
    /// Each add of an ACME record that is held, in the order of its row, whatever its state: a
    /// record that can stand in its zone until a removal of it settles. An add at
    /// `received` can stand after the recovery of the next start. The record in words is `None`
    /// for a row from before migration 8.
    pub fn held_adds(&self) -> Result<Vec<HeldAdd>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT a.command, a.zone, a.owner, a.value, c.state
                 FROM acme_records a JOIN commands c ON c.id = a.command
                 WHERE a.action = 'add' AND a.held = 1
                 ORDER BY c.received_at, c.id",
            )
            .map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
        let mut held = Vec::new();
        for row in rows {
            let (id, zone, owner, value, state) =
                row.map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
            // Migration 8 leaves all three empty in an older row. One or two empty is damage.
            let record = match (zone, owner, value) {
                (Some(zone), Some(owner), Some(value)) => Some(AcmeTxt { zone, owner, value }),
                (None, None, None) => None,
                _ => {
                    return Err(StoreError::unreadable(
                        "acme_records",
                        id,
                        "a part of its record in words and not the rest",
                    ));
                }
            };
            let state = CommandState::from_label(&state)
                .ok_or_else(|| StoreError::unreadable("commands", id.as_str(), "a state"))?;
            let id = CommandId::new(&id)
                .ok_or_else(|| StoreError::unreadable("acme_records", "", "an empty id"))?;
            held.push(HeldAdd { id, state, record });
        }
        Ok(held)
    }

    /// The entry of the ACME record of command `id`, and whether it is held, or `None` where the
    /// command is of another kind or the ledger holds no row of it.
    pub fn acme_entry(&self, id: &CommandId) -> Result<Option<(AcmeEntry, bool)>, StoreError> {
        let raw: Option<(String, Vec<u8>, Option<String>, bool)> = self
            .lock()
            .query_row(
                "SELECT action, digest, removes, held FROM acme_records WHERE command = ?1",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading an ACME record", &error))?;
        let Some((action, digest, removes, held)) = raw else {
            return Ok(None);
        };
        Ok(Some((acme_entry_of(id, &action, digest, removes)?, held)))
    }

    /// The row of command `id` and the entry of its ACME record, in one read, or `None` where the
    /// ledger holds no row of it. The entry is `None` for a command of another kind.
    pub fn acme_row(
        &self,
        id: &CommandId,
    ) -> Result<Option<(Recorded, Option<AcmeEntry>)>, StoreError> {
        let connection = self.lock();
        let found = connection
            .query_row(
                "SELECT c.id, c.revision, c.origin, c.actor, c.summary, c.state, c.problem,
                        c.generation, c.received_at, c.finished_at,
                        a.action, a.digest, a.removes
                 FROM commands c LEFT JOIN acme_records a ON a.command = c.id
                 WHERE c.id = ?1",
                params![id.as_str()],
                |row| {
                    let raw: Option<(String, Vec<u8>, Option<String>)> =
                        match row.get::<_, Option<String>>(10)? {
                            Some(action) => Some((action, row.get(11)?, row.get(12)?)),
                            None => None,
                        };
                    Ok((row_to_recorded(row)?, raw))
                },
            )
            .optional()
            .map_err(|error| {
                StoreError::failed("reading a command", &crate::short_read::words(&error))
            })?;
        let Some((recorded, raw)) = found else {
            return Ok(None);
        };
        let entry = raw
            .map(|(action, digest, removes)| acme_entry_of(id, &action, digest, removes))
            .transpose()?;
        Ok(Some((recorded?, entry)))
    }
}

/// The entry of command `id` from the columns of its row of `acme_records`.
fn acme_entry_of(
    id: &CommandId,
    action: &str,
    digest: Vec<u8>,
    removes: Option<String>,
) -> Result<AcmeEntry, StoreError> {
    let unreadable = |why: &str| StoreError::unreadable("acme_records", id.as_str(), why);
    let action = match (action, removes) {
        ("add", None) => AcmeAction::Add,
        ("remove", Some(add)) => AcmeAction::Remove {
            add: CommandId::new(add).ok_or_else(|| unreadable("an empty add"))?,
        },
        _ => return Err(unreadable("an action that does not match its add")),
    };
    let digest = digest
        .try_into()
        .map_err(|_| unreadable("a digest of the wrong size"))?;
    Ok(AcmeEntry { action, digest })
}
