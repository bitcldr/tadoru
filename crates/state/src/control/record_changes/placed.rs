//! The rows of `record_changes` that name a place in a journal, in one read, for the recovery of a
//! start (ADR-095 Decision 6, ADR-170, tasks 8a1a and 8a1b of
//! `09-authoritative-zones/07-zone-types.md`). The start checks each settled row against the
//! journal of its zone, and decides each pending row.

use rusqlite::OptionalExtension as _;
use rusqlite::types::ValueRef;
use tadoru_core::CommandId;

use super::super::{ControlStore, JournalPlace, hex};
use super::kinds::{RecordChange, RecordKey, RecordResult, RecordSettled};
use super::stored::{BOUNDED, RELATED, Raw};
use crate::error::StoreError;

/// The result of a row that names a place in a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacedResult {
    Pending,
    Applied,
    Failed,
    Unknown,
}

/// A row of `record_changes` that names a place in a journal, read whole, with what the recovery
/// of a start reads beside it: whether its command is at `received`, its one zone, and the command
/// that `journal_places` gives for its place, where one does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedRecordChange {
    change: RecordChange,
    result: PlacedResult,
    place: JournalPlace,
    received: bool,
    zone: String,
    holder: Option<CommandId>,
}

impl PlacedRecordChange {
    /// The row, as the read of one row gives it.
    pub fn change(&self) -> &RecordChange {
        &self.change
    }

    pub fn key(&self) -> RecordKey {
        self.change.key()
    }

    pub fn command(&self) -> &CommandId {
        self.change.command()
    }

    pub fn result(&self) -> PlacedResult {
        self.result
    }

    /// The place that the append meant.
    pub fn place(&self) -> JournalPlace {
        self.place
    }

    /// The revision of the live snapshot that the change read.
    pub fn revision(&self) -> u64 {
        self.change.revision()
    }

    /// Whether the command is at `received`: always for a pending row, and for a settled row only
    /// where the repair of a start still has to move it.
    pub fn received(&self) -> bool {
        self.received
    }

    /// The one zone of the command.
    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// The command that holds the place in `journal_places`, where one does.
    pub fn holder(&self) -> Option<&CommandId> {
        self.holder.as_ref()
    }
}

/// The one statement of [`ControlStore::placed_record_changes`]. `?1` is the current era. Each row
/// whose result can name a place comes, and each row that holds a place whatever its result, a
/// damaged one included, in the order of its zone, its journal, its sequence and its row id. The
/// columns 0 to 17 are those of the read of one row ([`Raw::of`]), and its kind and its counts at 26 to
/// 30. Then come the row id, the key id
/// where it is 16 octets, whether the row keeps its bounds, its era and its flag, and the rules of
/// migration 10 beside it (`RELATED`), and then the state of the command, the zone and the holder
/// of the place.
fn statement() -> String {
    format!(
        "SELECT r.command, r.caller, r.fingerprint, r.precondition, r.revision, r.result,
                r.settled_at, r.journal, r.sequence, r.outcomes, r.serial, r.version, r.rule,
                r.list, r.line, r.excerpt, r.status, r.body,
                r.rowid,
                CASE WHEN typeof(r.key_id) = 'blob' AND octet_length(r.key_id) = 16
                     THEN r.key_id END,
                {BOUNDED},
                typeof(r.era) = 'integer' AND r.era BETWEEN 1 AND ?1
                  AND typeof(r.counts_shared_quotas) = 'integer'
                  AND r.counts_shared_quotas IN (0, 1),
                {RELATED},
                (SELECT c.state FROM commands c WHERE c.id = r.command),
                (SELECT min(z.zone) FROM command_zones z WHERE z.command = r.command) AS zone,
                (SELECT p.command FROM journal_places p
                  WHERE p.journal = r.journal AND p.sequence = r.sequence),
                r.kind, r.added, r.removed, r.in_effect, r.skipped
         FROM record_changes r
         WHERE coalesce(r.result, '') NOT IN ('unchanged', 'not_held', 'refused')
            OR r.journal IS NOT NULL OR r.sequence IS NOT NULL
         ORDER BY zone, r.journal, r.sequence, r.rowid"
    )
}

impl ControlStore {
    /// Every row of `record_changes` whose result names a place in a journal, pending, `applied`,
    /// `failed` or `unknown`, and every row that holds a place whatever its result, in one
    /// statement and one snapshot, in the order of its zone, its journal and its sequence. The
    /// recovery of a start reads it once (ADR-095 Decision 6, ADR-170). Each row is read whole, by
    /// every rule of the read of one row but the window. A row that does not read is its
    /// [`StoreError::Unreadable`] in its place in the list, so it hides no other row: a key id that
    /// is not 16 octets, a column past its bound, an era or a flag that a row does not keep, a
    /// command, a zone or a witness that breaks the rules of migration 10 (a command with no zone
    /// or two among them), a column that its result does not hold, or any other column that does
    /// not read. An error of SQL, or a current era that does not read, is the error of the whole
    /// list.
    pub fn placed_record_changes(
        &self,
    ) -> Result<Vec<Result<PlacedRecordChange, StoreError>>, StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed("listing the placed record changes", &error)
        };
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(failed)?;
        let era: Option<i64> = transaction
            .query_row(
                "SELECT CASE WHEN typeof(era) = 'integer' AND era >= 1 THEN era END
                 FROM record_change_era WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?
            .flatten();
        let Some(era) = era else {
            return Err(StoreError::unreadable(
                "record_change_era",
                String::from("1"),
                "a current era that is not a whole number of 1 or more",
            ));
        };
        let mut statement = transaction.prepare(&statement()).map_err(failed)?;
        let rows = statement
            .query_map([era], |row| Ok(placed(row)))
            .map_err(failed)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(failed)?;
        Ok(rows)
    }

    /// The command that holds `place` in `journal_places`, or `None` where none does. A command id
    /// that does not read is [`StoreError::Unreadable`].
    pub fn holder_of(&self, place: JournalPlace) -> Result<Option<CommandId>, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("reading a place", &error);
        let (journal, sequence) = place.row()?;
        let holder: Option<String> = self
            .lock()
            .query_row(
                "SELECT CASE WHEN typeof(command) = 'text' THEN command END
                 FROM journal_places WHERE journal = ?1 AND sequence = ?2",
                rusqlite::params![journal.as_slice(), sequence],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?
            .map(|holder: Option<String>| holder.unwrap_or_default());
        holder
            .map(|holder| {
                CommandId::new(holder).ok_or_else(|| {
                    StoreError::unreadable(
                        "journal_places",
                        format!("{}:{sequence}", hex(&journal)),
                        "a command id that does not read",
                    )
                })
            })
            .transpose()
    }
}

/// One row of the statement, read, or why it does not read.
fn placed(row: &rusqlite::Row<'_>) -> Result<PlacedRecordChange, StoreError> {
    let rowid: i64 = row.get(18).unwrap_or_default();
    let key = match row.get_ref(19) {
        Ok(ValueRef::Blob(octets)) => <[u8; 16]>::try_from(octets).ok(),
        _ => None,
    };
    let Some(key) = key else {
        return Err(StoreError::unreadable(
            "record_changes",
            format!("row {rowid}"),
            "a key id that is not 16 octets",
        ));
    };
    let broken = |problem: &str| StoreError::unreadable("record_changes", hex(&key), problem);
    let holds = |index: usize| matches!(row.get_ref(index), Ok(ValueRef::Integer(1)));
    if !holds(20) {
        return Err(broken("a column past its bound"));
    }
    if !holds(21) {
        return Err(broken(
            "an era or a flag of the quotas that a row does not keep",
        ));
    }
    if !holds(22) {
        return Err(broken(
            "a command, a zone or a witness that its row does not have",
        ));
    }
    let key = RecordKey::new(key);
    let change = Raw::of(row, 26)
        .and_then(|raw| raw.read(&key))
        .map_err(broken)?;
    let (result, place) = match change.result() {
        RecordResult::Pending { place, .. } => (PlacedResult::Pending, place.place()),
        RecordResult::Settled { settled, .. } => match settled {
            RecordSettled::Applied { place, .. } => (PlacedResult::Applied, place.place()),
            RecordSettled::Failed { place, .. } => (PlacedResult::Failed, place.place()),
            RecordSettled::Unknown { place } => (PlacedResult::Unknown, place.place()),
            _ => return Err(broken("a result that names no place")),
        },
    };
    let text = |index: usize| match row.get_ref(index) {
        Ok(ValueRef::Text(text)) => std::str::from_utf8(text).ok(),
        _ => None,
    };
    let received = match text(23) {
        Some(state) => state == "received",
        None => return Err(broken("a command with no state")),
    };
    let zone = text(24)
        .filter(|zone| !zone.is_empty())
        .ok_or_else(|| broken("a zone that does not read"))?
        .to_owned();
    let holder = match row.get_ref(25) {
        Ok(ValueRef::Null) => None,
        _ => Some(
            text(25)
                .and_then(CommandId::new)
                .ok_or_else(|| broken("a holder of its place that does not read"))?,
        ),
    };
    Ok(PlacedRecordChange {
        change,
        result,
        place,
        received,
        zone,
        holder,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
