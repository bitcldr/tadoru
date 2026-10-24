//! The steps of `recover` for the changes of records (plan 3 of tasks 8a and 8b, section 1): after
//! the commands with a revision, the running generation is read again, its thaws go into the
//! journals, and a new journal of each zone of a row with a place is finished, before any row is
//! read for its decision.

use super::super::ConfigManager;

impl ConfigManager {
    /// The steps between the commands with a revision and the rest, which `recover` runs once:
    /// the thaws that the running generation commits ([`ConfigManager::finish_running_thaws`]),
    /// and then the finish of each new journal of a zone of a row with a place
    /// ([`ConfigManager::finish_row_journals`]). Each reads the pointer and the record of the
    /// running generation again, after the commands with a revision moved it. Gives the zones
    /// whose thaw went in.
    pub(in crate::command) fn between_passes(&self) -> Vec<zone::ZoneId> {
        let thawed = self.finish_running_thaws();
        self.finish_row_journals();
        thawed
    }

    /// Finish the `updates.jnl.new` that a cut or a remake left in each zone of a row of a change
    /// of records with a place, where the running generation holds the zone (ADR-079,
    /// `finish_journal`). The next writer of the zone would finish it, but a row that the start
    /// leaves pending holds every writer back, and the replay of the start finishes no journal.
    /// So the start finishes it before it reads the rows (R8P-004). The zones come from a first
    /// read of the rows, and the rows are read again for their decisions after it (R8Q-006). A
    /// zone of a row that does not read is not known, and a finish that fails is logged; the
    /// reading of the zone then says why its rows wait.
    fn finish_row_journals(&self) {
        let Ok(Some(revision)) = self.generations.current() else {
            return;
        };
        let Ok(Some(record)) = self.recorded_generation(revision) else {
            return;
        };
        let rows = match self.control.placed_record_changes() {
            Ok(rows) => rows,
            Err(error) => {
                tracing::error!(%error, "the ledger cannot list the changes of records, so the start finishes no new journal of their zones");
                return;
            }
        };
        let zones: std::collections::BTreeSet<zone::ZoneId> = rows
            .iter()
            .flatten()
            .filter_map(|row| zone::ZoneId::new(row.zone()).ok())
            .filter(|id| holds_zone(&record, id))
            .collect();
        for id in zones {
            if let Err(failure) = self.finish_journal(&id, revision) {
                tracing::error!(zone = %id, %failure, "the new journal of a zone of a change of records cannot be finished");
            }
        }
    }
}

/// Whether `record` holds zone `id`: its marks name the zone, it lists the zone as unmarked, or it
/// holds a file of the directory of the zone.
fn holds_zone(record: &crate::ConfigGeneration, id: &zone::ZoneId) -> bool {
    let directory = std::path::Path::new(crate::zones::DIR).join(id.as_str());
    record
        .journals
        .iter()
        .any(|marks| marks.zone == id.as_str())
        || record.unmarked.iter().any(|zone| zone == id.as_str())
        || record
            .manifest
            .iter()
            .any(|entry| entry.path.starts_with(&directory))
}
