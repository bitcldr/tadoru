//! The rows of changes of records that the recovery of a start leaves for its replay, and their
//! settlement after the replay publishes the zones (ADR-095 Decision 6 step 2, task 8b, plan 3
//! section 8).

use state::JournalPlace;
use tadoru_core::CommandId;

use super::super::updates::Replayed;
use super::super::{ConfigManager, Owed, Until};
use super::decide::{TORN_CUT, not_in_journal};
use super::settle::StartSettled;

/// A pending row that the recovery of this start decided as far as it can before the replay: its
/// key, its command, its zone, its own place, and what the journal holds there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct Recovering {
    key: state::RecordKey,
    command: CommandId,
    zone: zone::ZoneId,
    place: JournalPlace,
    waits: Waits,
}

/// What the journal holds at the place of a row that waits for the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Waits {
    /// The intended journal is current, its last whole frame is just before the place, and a short
    /// frame follows, which the replay cuts.
    Torn,
}

impl Recovering {
    /// The row of `key` and `command` of `zone`, at `place`, that waits for the replay as `waits`
    /// says.
    pub(in crate::command) fn new(
        key: state::RecordKey,
        command: CommandId,
        zone: zone::ZoneId,
        place: JournalPlace,
        waits: Waits,
    ) -> Self {
        Self {
            key,
            command,
            zone,
            place,
            waits,
        }
    }

    /// The command of the row.
    pub(in crate::command) fn command(&self) -> &CommandId {
        &self.command
    }
}

impl ConfigManager {
    /// Settle each row that the recovery of this start left for the replay, against `replayed`,
    /// which the replay just published, under its lock (task 8b1a). Every head of a zone that owes
    /// is held already (R8Q-003). A torn row settles `failed` with `not-in-journal` only where the
    /// replay cut and synced its short frame, right after the transaction before its place
    /// (R8Q-005, [`cut_its_frame`]). Where a row settles, the replayed head of its zone goes back,
    /// where the replay serves the zone, and only then its entry goes. A row that does not settle
    /// waits for the next start ([`Owed::Started`]). Gives the zones that it stops, each with the
    /// reason, which the start adds to the zones that its replay stops (R8BA-003).
    pub(in crate::command) fn settle_recovering(
        &self,
        replayed: &Replayed,
    ) -> Vec<(zone::ZoneId, String)> {
        let rows: Vec<Recovering> = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(|owed| match owed {
                Owed::Recovering(row) => Some((**row).clone()),
                _ => None,
            })
            .collect();
        let mut stopped = Vec::new();
        if rows.is_empty() {
            return stopped;
        }
        let now = self.wall_now();
        for row in rows {
            let settled = match row.waits {
                Waits::Torn => self.settle_torn(&row, replayed, now),
            };
            match settled {
                Ok(StartSettled::Done) => {
                    tracing::warn!(command = %row.command, zone = %row.zone, "the start settled a change of records after its replay");
                    let served = !replayed.stopped.iter().any(|(id, _)| *id == row.zone)
                        && !replayed.at_files.iter().any(|(id, _)| *id == row.zone);
                    if served && let Some(head) = replayed.head_of(&row.zone) {
                        self.set_head(&row.zone, head);
                    }
                    self.forget_recovering(&row);
                }
                Ok(StartSettled::Owed) => {
                    self.wait_again(&row, "the ledger did not take its settlement");
                }
                Ok(StartSettled::Disagrees(what)) => {
                    let reason = super::reading::stop_reason(&row.command, &what);
                    self.stop_zone(&row.zone, &reason);
                    self.wait_again(&row, &reason);
                    stopped.push((row.zone.clone(), reason));
                }
                Err(why) => self.wait_again(&row, &why),
            }
        }
        stopped
    }

    /// The settlement of the torn row `row` at `now`, where the replay of `replayed` cut its short
    /// frame, or why it waits.
    fn settle_torn(
        &self,
        row: &Recovering,
        replayed: &Replayed,
        now: i64,
    ) -> Result<StartSettled, String> {
        if !cut_its_frame(row, &replayed.torn) {
            return Err(String::from(
                "the replay of the start did not cut the torn frame at its place",
            ));
        }
        let settlement = not_in_journal(&row.command, TORN_CUT)
            .ok_or_else(|| String::from("the answer of the settlement does not build"))?;
        Ok(self.settle_at_start(&row.key, &row.command, &|_| settlement.clone(), now))
    }

    /// The entry of `row` goes, where it is still the entry of its zone.
    fn forget_recovering(&self, row: &Recovering) {
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Some(row.zone.clone());
        if matches!(owed.get(&key), Some(Owed::Recovering(held)) if held.command == row.command) {
            owed.remove(&key);
        }
    }

    /// The entry of `row` becomes a row that a start left, which the next start decides once the
    /// cause that `why` names is gone. Its head stays held.
    fn wait_again(&self, row: &Recovering, why: &str) {
        tracing::warn!(command = %row.command, zone = %row.zone, %why, "a change of records waits for the next start, and its zone takes no change of its journal until then");
        let mut owed = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Some(row.zone.clone());
        if matches!(owed.get(&key), Some(Owed::Recovering(held)) if held.command == row.command) {
            owed.insert(key, Owed::started(row.command.clone(), Until::NextStart));
        }
    }
}

/// Whether `torn`, the short frames that the replay of the start cut and synced, holds the one of
/// `row`: in its zone and its journal, right after the transaction before its place.
fn cut_its_frame(row: &Recovering, torn: &[(zone::ZoneId, [u8; 16], u64)]) -> bool {
    let before = row.place.sequence.saturating_sub(1);
    torn.iter().any(|(zone, journal, last)| {
        *zone == row.zone && *journal == row.place.journal && *last == before
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
