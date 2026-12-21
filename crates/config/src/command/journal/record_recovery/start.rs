//! The steps of `recover` for the changes of records: after the commands with a revision, the
//! running generation is read again, its thaws go into the journals, a new journal of each zone of
//! a row with a place is finished, and then every row with a place is read once, checked or decided
//! against the journal of its zone, and its command repaired or held.

use std::collections::BTreeMap;
use tadoru_core::Revision;

use super::reading::{FileOf, Reading};
use super::rows::RecordsRecovered;
use crate::command::ConfigManager;

impl crate::command::Locked<'_> {
    /// The steps between the commands with a revision and the rest, which `recover` runs once at
    /// `now`: the thaws that the running generation commits ([`ConfigManager::finish_running_thaws`]),
    /// the finish of each new journal of a zone of a row with a place
    /// ([`ConfigManager::finish_row_journals`]), and the recovery of the rows
    /// ([`ConfigManager::recover_records`]). Each reads the pointer and the record of the running
    /// generation again, after the commands with a revision moved it. `decides` says whether the
    /// start decides pending rows and moves the commands of settled rows on: not where it could not
    /// tell which commands rows name. Gives the zones whose thaw went in, and what the recovery of
    /// the rows did.
    pub(in crate::command) fn between_passes(
        &self,
        now: i64,
        decides: bool,
    ) -> (Vec<zone::ZoneId>, RecordsRecovered) {
        let thawed = self.finish_running_thaws();
        let unfinished = self.finish_row_journals();
        let records = self.recover_records(now, &unfinished, decides);
        (thawed, records)
    }
}

impl ConfigManager {
    /// The running revision and its record, or `None` where the pointer or the record does not
    /// read, or nothing runs.
    pub(super) fn running_record(&self) -> Option<(u64, crate::ConfigGeneration)> {
        let revision = self.generations.current().ok()??;
        let record = self.recorded_generation(revision).ok()??;
        Some((revision.value(), record))
    }

    /// Finish the `updates.jnl.new` that a cut or a remake left in each zone of a row of a change
    /// of records with a place, where the running generation holds the zone (`finish_journal`). The
    /// next writer of the zone would finish it, but a row that the start leaves pending holds every
    /// writer back, and the replay of the start finishes no journal. So the start finishes it
    /// before it reads the rows. The zones come from a first read of the rows, and the rows are
    /// read again for their decisions after it. A zone of a row that does not read is not known.
    /// Gives each zone whose finish failed, with the reason, for the recovery of its rows.
    fn finish_row_journals(&self) -> BTreeMap<zone::ZoneId, String> {
        let mut failed = BTreeMap::new();
        let Some((revision, record)) = self.running_record() else {
            return failed;
        };
        let rows = match self.control.placed_record_changes() {
            Ok(rows) => rows,
            Err(error) => {
                tracing::error!(%error, "the ledger cannot list the changes of records, so the start finishes no new journal of their zones");
                return failed;
            }
        };
        let zones: std::collections::BTreeSet<zone::ZoneId> = rows
            .iter()
            .flatten()
            .filter_map(|row| zone::ZoneId::new(row.zone()).ok())
            .filter(|id| holds_zone(&record, id))
            .collect();
        for id in zones {
            #[cfg(test)]
            let finished = match FAIL_FINISH.with(|fail| fail.replace(false)) {
                true => Err(crate::command::UpdateFailed::failed(
                    "a finish that fails, for a test",
                )),
                false => self.finish_journal(&id, revision),
            };
            #[cfg(not(test))]
            let finished = self.finish_journal(&id, revision);
            if let Err(failure) = finished {
                tracing::error!(zone = %id, %failure, "the new journal of a zone of a change of records cannot be finished");
                failed.insert(id, failure.to_string());
            }
        }
        failed
    }

    /// What the start reads of zone `id` under `running`: the chain, with the header of the file of
    /// its current journal, and that file, synced and read once, by the rules of the start: the
    /// base, the marks and the floor (`unheld_by_file`), and the lost rule (`known_pairs`, `lost`),
    /// as the scan of the commands that wait reads it. A new journal of the zone that did not
    /// finish (`unfinished`), and a ledger that cannot give the chain, make the zone one that the
    /// start cannot read. A zone with no chain keeps its file, where it is a journal of the zone.
    pub(super) fn read_zone(
        &self,
        id: &zone::ZoneId,
        (revision, record): &(u64, crate::ConfigGeneration),
        unfinished: Option<&String>,
    ) -> Reading {
        if let Some(failure) = unfinished {
            return Reading::Unsure(format!(
                "the new journal of the zone does not finish: {failure}"
            ));
        }
        let marks = record
            .journals
            .iter()
            .find(|marks| marks.zone == id.as_str());
        let listed = record.unmarked.iter().any(|zone| zone == id.as_str());
        let bytes = read_synced(&self.roots.state.path.join(crate::ZONES_DIR), id);
        let reading = match &bytes {
            Ok(Some(bytes)) => Some(zone::journal::outline(bytes)),
            _ => None,
        };
        let header = reading
            .as_ref()
            .and_then(|reading| reading.as_ref().ok())
            .map(|reading| &reading.header);
        let (chain, journals) =
            match self.chain_of_zone(id, Revision::new(*revision), marks, listed, header) {
                Ok(Some(anchored)) => anchored,
                Ok(None) => {
                    let file = match (bytes, reading) {
                        (Err(error), _) => Err(format!("the journal does not read: {error}")),
                        (Ok(None), _) => Ok(None),
                        (Ok(Some(_)), Some(Ok(reading))) if reading.header.zone == *id => {
                            Ok(Some(FileOf::of(&reading)))
                        }
                        (Ok(Some(_)), Some(Ok(_))) => Ok(None),
                        (Ok(Some(_)), _) => {
                            Err("the header of the journal does not read".to_owned())
                        }
                    };
                    return Reading::NoChain { file };
                }
                Err(error) => {
                    return Reading::Unsure(format!(
                        "the ledger cannot give the chain of the zone: {error}"
                    ));
                }
            };
        let unread = |why: String, base: Option<u64>| Reading::Unread {
            chain: chain.clone(),
            why,
            base,
        };
        let reading = match (bytes, reading) {
            (Err(error), _) => return unread(format!("the journal does not read: {error}"), None),
            (Ok(None), _) => return unread("the journal is missing".to_owned(), None),
            (Ok(Some(_)), Some(Err(error))) => {
                return unread(
                    format!("the header of the journal does not read: {error}"),
                    None,
                );
            }
            (Ok(Some(_)), Some(Ok(reading))) => reading,
            (Ok(Some(_)), None) => return unread("the journal does not read".to_owned(), None),
        };
        if reading.header.zone != *id {
            return unread(
                format!("the header names zone {}", reading.header.zone),
                None,
            );
        }
        if reading.header.id.octets() != chain.current() {
            return unread(
                "the file holds a journal that is not the current journal of the zone".to_owned(),
                None,
            );
        }
        let base = Some(reading.header.base);
        let row = journals
            .iter()
            .find(|journal| journal.journal == chain.current())
            .map(|journal| (journal.row.base, journal.row.base_checksum));
        if let Some(why) = super::super::updates::unheld_by_file(
            &chain,
            row,
            &reading.header,
            marks,
            super::super::updates::frame_in(&reading.frames),
        ) {
            return unread(why, base);
        }
        // The lost rule: a sequence that the ledger, the marks or this process knows past the end
        // of the file means that the file lost answered transactions.
        let pairs = match self.known_pairs(id, &chain, &journals, marks) {
            Ok(pairs) => pairs,
            Err(error) => {
                return Reading::Unsure(format!(
                    "the ledger cannot say where the journal ends: {error}"
                ));
            }
        };
        let last = reading.sequence();
        let file = zone_store::journal::lost::FileReading::Holds {
            header: &reading.header,
            end: last,
        };
        let known = zone_store::journal::lost::Known {
            in_place: journals
                .iter()
                .any(|journal| journal.journal == chain.current() && journal.row.in_place),
            waiting: self.waiting_names(id),
        };
        if let Some(lost) = zone_store::journal::lost::lost(&chain, file, pairs, known) {
            return unread(format!("the journal is lost: {lost}"), base);
        }
        Reading::Read {
            file: FileOf::of(&reading),
            chain,
        }
    }
}

/// The octets of the journal of zone `id` in `zones`, synced with its directory before the read,
/// so a frame that the last run wrote and did not sync is not read from the cache alone, as the
/// scan of the start reads it. `None` where no file is there. It opens through held directories,
/// with no link followed and only where it is a regular file, so a link, a named pipe or a socket
/// at the place is a journal that does not read, in the words of the place and its way out, and
/// nothing there makes the start wait.
fn read_synced(zones: &std::path::Path, id: &zone::ZoneId) -> Result<Option<Vec<u8>>, String> {
    let held = match zone_store::journal::held::reader(
        zones,
        id,
        zone_store::journal::held::Name::Journal,
    ) {
        Ok(Some(held)) => held,
        Ok(None) => return Ok(None),
        Err(unread) => return Err(format!("{unread}. {}", unread.way_out())),
    };
    held.sync()
        .and_then(|()| held.take())
        .map(|(_, bytes)| Some(bytes))
        .map_err(|unread| unread.to_string())
}

/// Whether `record` holds zone `id`: its marks name the zone, it lists the zone as unmarked, or it
/// holds a file of the directory of the zone.
fn holds_zone(record: &crate::ConfigGeneration, id: &zone::ZoneId) -> bool {
    let directory = std::path::Path::new(crate::ZONES_DIR).join(id.as_str());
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

#[cfg(test)]
thread_local! {
    /// Set by a test to make the next finish of a new journal of a zone of a row fail.
    pub(in crate::command) static FAIL_FINISH: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
