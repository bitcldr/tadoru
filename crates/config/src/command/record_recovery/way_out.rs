//! Whether the recovery of the next start stops a zone for its changes of records, as a journal
//! command reads it before a cut or a remake (R8AA-002). A cut below the place of the change, or
//! a remake, is the way out of such a stop that ADR-170 names, so the journal commands take such a
//! zone as they take a zone that the replay stops for its journal.

use state::PlacedRecordChange;

use super::super::ConfigManager;
use super::check::{Check, Settled, check};
use super::reading::{Reading, stop_reason};

impl ConfigManager {
    /// The reason that the recovery of the next start stops zone `id` for, by the rules of the
    /// start that read the ledger and the journal alone, or `None` where it does not stop it, or
    /// where it stops every zone, which no cut or remake clears. `unfinished` holds the commands
    /// that the ledger holds unfinished, none with a revision. It writes nothing, and a read that
    /// fails gives `None`, so the journal command refuses the zone as before.
    ///
    /// The stops are those of a settled row that disagrees with the journal, of a pending row that
    /// the decision stops, of two pending rows in the zone, and of a change of records with no row
    /// whose frame the journal holds. A stop that only a write of the start finds, such as a
    /// settlement that the ledger refuses, is not here. The start finds it again from the ledger.
    pub(in crate::command) fn records_stop_of(
        &self,
        id: &zone::ZoneId,
        unfinished: &[state::Recorded],
    ) -> Option<String> {
        let rows = self.control.placed_record_changes().ok()?;
        let rows = rows.into_iter().collect::<Result<Vec<_>, _>>().ok()?;
        let rows: Vec<&PlacedRecordChange> = rows
            .iter()
            .filter(|row| row.zone() == id.as_str())
            .collect();
        let running = self.running_record()?;
        let of_zone = self.journals_of(id, rows.iter().copied()).ok()?;
        let (rows, stray): (Vec<&PlacedRecordChange>, Vec<&PlacedRecordChange>) = rows
            .into_iter()
            .partition(|row| of_zone.get(&row.place().journal) == Some(&true));
        if stray.iter().any(|row| Settled::of(row.result()).is_some()) {
            return None;
        }
        let reading = self.read_zone(id, &running, None);
        let (settled, pending): (Vec<&PlacedRecordChange>, Vec<&PlacedRecordChange>) = rows
            .into_iter()
            .partition(|row| Settled::of(row.result()).is_some());
        for row in settled {
            let Some(settled) = Settled::of(row.result()) else {
                continue;
            };
            if let Check::Stop(reason) = check(row.command(), settled, row.place(), &reading) {
                return Some(reason);
            }
        }
        if let Some(reason) = self.pending_stop(id, &pending, &reading) {
            return Some(reason);
        }
        self.unrowed_stop(unfinished, &reading)
    }

    /// The stop of a change of records at `received` in `unfinished` that has no row, where the
    /// file of `reading` holds its frame (R8P-003, R8A-005).
    fn unrowed_stop(&self, unfinished: &[state::Recorded], reading: &Reading) -> Option<String> {
        let Reading::Read { file, .. } = reading else {
            return None;
        };
        let records: Vec<tadoru_core::CommandId> = unfinished
            .iter()
            .filter(|command| {
                command.revision.is_none()
                    && command.state == tadoru_core::CommandState::Received
                    && command.id.as_str().starts_with("records:")
            })
            .map(|command| command.id.clone())
            .collect();
        if records.is_empty() {
            return None;
        }
        let rowed = self.control.record_change_commands(&records).ok()?;
        records
            .iter()
            .filter(|command| !rowed.contains(*command))
            .find(|command| {
                let digest = super::super::updates::command_digest(command);
                !file.of_digest(&digest).is_empty()
            })
            .map(|command| stop_reason(command, "it has no row, and the journal holds its frame"))
    }
}
