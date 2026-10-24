//! The version of the records of a zone in the answer of a change of records that the start
//! settles `applied` (ADR-095 Decision 6, the last paragraph of the recovery, and Decision 7;
//! R8P-010): the files of the revision of its row, and its own journal up to its place.

use state::JournalPlace;
use zone::journal::{Header, JournalId, Replacement};

use super::super::remake::hex;
use super::super::view::version_in_record;
use super::super::{CommandError, ConfigManager};
use super::reading::FileOf;

impl ConfigManager {
    /// The version of the records of `zone` that the live answer of a change at `place` under
    /// `revision` named, from the current file `file` of the zone, which holds every frame up to
    /// `place` with its checksum (ADR-095 Decision 7). The files are those that the record of
    /// `revision` gives the zone, the base is the base of its marks where they name the journal of
    /// `place`, and else the base of the header of that journal, and the history is the digest of
    /// that journal up to `place`. `Ok(None)` only where the ledger holds no record of `revision`,
    /// or one that does not decode, which settles `applied` with no version (ADR-095). A read of
    /// the ledger that fails, or any other input that is missing, is an error, and the row stays
    /// pending for the next start (R8B-003).
    pub(super) fn historical_version(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
        place: JournalPlace,
        file: &FileOf,
    ) -> Result<Option<String>, String> {
        let read = self.recorded_generation(revision);
        #[cfg(test)]
        let read = match RECORD_FAILS.with(|fails| fails.replace(false)) {
            true => Err(CommandError::Storage(state::StoreError::Refused {
                problem: String::from("a read of the record fails, for a test"),
            })),
            false => read,
        };
        let record = match read {
            Ok(Some(record)) => record,
            Ok(None) | Err(CommandError::Invalid(_)) => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "the ledger cannot read the record of revision {revision}: {error}"
                ));
            }
        };
        let listed = match self.listed_unanchored(zone, revision) {
            Ok(Some(listed)) => listed,
            Ok(None) => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "the ledger cannot say whether revision {revision} lists the zone: {error}"
                ));
            }
        };
        let header = self.intended_header(zone, place.journal, file)?;
        let history = history_through(&header, file, place.sequence)?;
        version_in_record(&record, zone, listed, (place, history, header.base))
            .map(Some)
            .ok_or_else(|| format!("the record of revision {revision} holds no file of the zone"))
    }

    /// The header that journal `journal` of `zone` had when the change landed: the header of the
    /// file where the file holds that journal. Else a cut replaced it, which keeps its base and its
    /// checksum, and the ledger gives the replacement of `journal` itself, which its header named
    /// (R8Q-010). No prune moves a base while the change waits.
    fn intended_header(
        &self,
        zone: &zone::ZoneId,
        journal: [u8; 16],
        file: &FileOf,
    ) -> Result<Header, String> {
        if file.journal() == journal {
            return Ok(file.header().clone());
        }
        let replacement = self.control.replacement(journal).map_err(|error| {
            format!(
                "the ledger cannot give the replacement of journal {}: {error}",
                hex(&journal)
            )
        })?;
        Ok(Header {
            zone: zone.clone(),
            id: JournalId::new(journal),
            base: file.base(),
            base_checksum: file.header().base_checksum,
            replacement: replacement.map(|replacement| match replacement {
                state::Replacement::Cut { from, at } => Replacement::Cut {
                    at,
                    from: JournalId::new(from),
                },
                state::Replacement::Remake { from } => Replacement::Remake {
                    from: from.map(JournalId::new),
                },
            }),
        })
    }
}

/// The digest of the journal with `header` up to `sequence` (`history_of`), over the whole frames
/// of `file` after the base, each with its checksum, which a cut copies as it is.
fn history_through(header: &Header, file: &FileOf, sequence: u64) -> Result<[u8; 32], String> {
    let mut history = crate::journal::history_start(header);
    for at in header.base.saturating_add(1)..=sequence {
        let frame = file
            .frame(at)
            .ok_or_else(|| format!("the journal holds no whole frame at {at}"))?;
        history = crate::journal::history_step(history, at, &frame.checksum);
    }
    Ok(history)
}

#[cfg(test)]
thread_local! {
    /// Whether the next read of a record for the version of a settlement fails, for a test.
    pub(in crate::command) static RECORD_FAILS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
