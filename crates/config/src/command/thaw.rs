//! The thaw of a frozen zone: the files of its directory in the config root, checked and compared
//! with the zone at its freeze, become a generation that commits the thaw, and the thaw transaction
//! goes into the journal after the flip (`09-authoritative-zones/06-freeze-thaw.md`).
//!
//! The command applier thaws under its lock, so no update, generation or checkpoint comes between
//! the steps. Activating the generation is the commit of the thaw. A start that finds the journal
//! without the thaw appends it from the record of the generation (`ConfigGeneration::thaws`).

use super::updates::Head;
use super::{CommandError, CommandId, ConfigManager};
use crate::error::ConfigError;
use crate::generation::ThawRecord;

impl ConfigManager {
    /// The zone `zone` that the file set `edited` makes, where a thaw takes it: it reads, it has a
    /// `zone.toml` and a `records.zone`, the edit does not turn it off, and where its records
    /// differ from `at_freeze`, the zone at the freeze at serial `frozen`, its serial is ahead of
    /// that serial by RFC 1982.
    fn thawed_zone(
        &self,
        zone: &zone::ZoneId,
        edited: &crate::generation::FileSet,
        at_freeze: &zone::Zone,
        frozen: u32,
    ) -> Result<zone::Zone, CommandError> {
        let root = &self.roots.config.path;
        let parts = crate::zones::parts_in_set(root, edited, zone)?;
        if parts.meta.is_none() || parts.records.is_none() {
            return Err(refused(
                self,
                zone,
                "its directory in the config root has no zone.toml or no records.zone, so it \
                 makes no zone",
            ));
        }
        let thawed = crate::zones::one(root, zone, &parts)?;
        if !thawed.enabled() {
            return Err(refused(
                self,
                zone,
                "the edit turns the zone off. Thaw it first, then turn it off",
            ));
        }
        let serial = thawed.soa().serial;
        if records_of(&thawed) != records_of(at_freeze) && !zone::is_ahead(serial, frozen) {
            return Err(refused(
                self,
                zone,
                &format!(
                    "the records changed and the serial did not move: the file is at serial \
                     {serial}, and the freeze at serial {frozen}. A secondary takes the change \
                     only where the serial is ahead of it (RFC 1982). Raise the serial in the SOA \
                     record, then thaw"
                ),
            ));
        }
        Ok(thawed)
    }

    /// Hold a thaw of zone `zone` to its journal and its files, for the staging of its generation
    /// from the file set `files` under the running revision `current`, as the command `id`,
    /// whatever made it: the zone is neither stopped nor unsettled, no other unfinished command
    /// comes first, the journal ends in the freeze that `thaw` follows, and the zone that `files`
    /// make is one that a thaw takes, at the serial that `thaw` records.
    pub(super) fn check_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        files: &crate::generation::FileSet,
        (current, id): (Option<u64>, &CommandId),
    ) -> Result<(), CommandError> {
        if thaw.zone != zone.as_str() {
            return Err(refused(self, zone, "the thaw names another zone"));
        }
        // What `thaw` refuses before its row, whoever made the command.
        if let Some(reason) = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(zone)
        {
            return Err(refused(
                self,
                zone,
                &format!("the zone is stopped: {reason}"),
            ));
        }
        if let Some(Head::Unsettled { .. }) = self.head(zone) {
            return Err(refused(
                self,
                zone,
                "the last update of the zone did not settle, and the next update or start \
                 settles it",
            ));
        }
        if let Some(problem) = self.waiting_command(zone, Some(id))? {
            return Err(refused(self, zone, &problem));
        }
        let reading = self.journal_reading(zone)?;
        let follows = reading.transactions.last().is_some_and(|(last, _)| {
            last.kind == zone::journal::Kind::Freeze
                && last.sequence.checked_add(1) == Some(thaw.sequence)
                && last.serial_after == thaw.serial_before
        });
        if !follows {
            return Err(refused(
                self,
                zone,
                "its journal does not end in the freeze that the thaw follows",
            ));
        }
        let held = self.current_files(current)?;
        let root = &self.roots.config.path;
        let at_freeze =
            crate::zones::one(root, zone, &crate::zones::parts_in_set(root, &held, zone)?)?;
        let thawed = self.thawed_zone(zone, files, &at_freeze, thaw.serial_before)?;
        if thawed.soa().serial != thaw.serial_after {
            return Err(refused(
                self,
                zone,
                "the files are at another serial than the thaw records",
            ));
        }
        Ok(())
    }

    /// Append the thaw `thaw` of zone `zone` to its journal, synced, after the flip of its
    /// generation `generation`. Where it cannot, the zone is stopped in this process, which the
    /// publish that follows keeps. The journal then does not hold the thaw that the running
    /// generation commits, so every later generation is refused until a start appends it
    /// ([`ConfigManager::waiting_thaw`], `06-freeze-thaw.md`).
    pub(super) fn finish_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        generation: &crate::generation::ConfigGeneration,
    ) {
        let outcome = match self.append_waiting_thaw(zone, thaw, generation) {
            Ok(Waits::Appended(place, history)) => Ok((place, history)),
            Ok(Waits::Holds) => Err("the journal holds the thaw already".to_string()),
            Ok(Waits::Not(why)) | Err(why) => Err(why),
        };
        match outcome {
            Ok((place, history)) => self.set_head(
                zone,
                Head::At {
                    place,
                    history,
                    revision: generation.revision,
                },
            ),
            Err(problem) => {
                let reason: std::sync::Arc<str> = std::sync::Arc::from(
                    format!(
                        "the thaw could not be appended, and the next start appends it: {problem}"
                    )
                    .as_str(),
                );
                tracing::error!(%zone, %reason, "the zone is stopped");
                self.stopped
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(zone.clone(), std::sync::Arc::clone(&reason));
            }
        }
    }

    /// Append the thaw `thaw` of zone `zone` that `generation` commits, where its journal waits
    /// for it: the journal is the one that the marks of the zone name, its last whole transaction
    /// is the freeze that the thaw follows, from the serial of the thaw, and the ledger knows
    /// nothing past the freeze. The same predicate reads the journal of a generation that waits
    /// ([`super::updates::thaw_pending`]). A torn frame after the freeze is the torn append of the
    /// thaw, and is cut first.
    fn append_waiting_thaw(
        &self,
        zone: &zone::ZoneId,
        thaw: &ThawRecord,
        generation: &crate::generation::ConfigGeneration,
    ) -> Result<Waits, String> {
        #[cfg(test)]
        if FAIL_THAW_APPEND.with(|fail| fail.replace(false)) {
            return Err("a write that fails, for a test".to_string());
        }
        #[cfg(test)]
        if REPLACE_BEFORE_THAW_APPEND.with(|replace| replace.replace(false)) {
            replace_journal_for_a_test(&self.journal_path(zone));
        }
        let Some(marks) = generation
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str())
        else {
            return Ok(Waits::Not(
                "the generation marks no journal of the zone".to_string(),
            ));
        };
        let zones_dir = self.roots.state.path.join(crate::zones::DIR);
        let (mut journal, reading) =
            crate::journal::Journal::open(&zones_dir, zone).map_err(|error| error.to_string())?;
        if holds_thaw(&reading, marks, thaw) {
            return Ok(Waits::Holds);
        }
        let id = reading.header.id.octets();
        if !super::updates::thaw_pending(&reading, marks, thaw) {
            return Ok(Waits::Not(
                "the journal is not the one that the generation marks, or does not end in the \
                 freeze of the thaw"
                    .to_string(),
            ));
        }
        if self.knows_past(id, thaw.sequence.saturating_sub(1)) {
            return Ok(Waits::Not(
                "the ledger knows a transaction past the freeze".to_string(),
            ));
        }
        if journal.tail() == crate::journal::Tail::Short {
            journal.cut().map_err(|error| error.to_string())?;
        }
        let checksum = journal
            .append(&thaw.transaction())
            .map_err(|error| error.to_string())?;
        let place = state::JournalPlace {
            journal: id,
            sequence: thaw.sequence,
        };
        if let Err(error) = self.control.record_highest(place) {
            tracing::warn!(
                %zone,
                %error,
                "a thaw is appended, and the ledger did not take its place"
            );
        }
        let history = super::updates::history_step(
            super::updates::history_of(&reading),
            thaw.sequence,
            &checksum,
        );
        Ok(Waits::Appended(place, history))
    }

    /// The thaw that the running generation commits and the journal of its zone does not hold
    /// yet, with the zone and why. While one waits, no generation comes after the one that
    /// records it, so the record that the start appends it from stays the one that runs. It is
    /// read from the record of the running generation and the journal, so a process that did not
    /// make the thaw, and a start whose append failed, hold to it too. A journal that does not
    /// read holds no thaw.
    pub(super) fn waiting_thaw(&self) -> Result<Option<(zone::ZoneId, String)>, CommandError> {
        Ok(self
            .waiting_thaw_record()?
            .map(|(zone, _, why)| (zone, why)))
    }

    /// [`ConfigManager::waiting_thaw`], with the record of the thaw that waits.
    pub(super) fn waiting_thaw_record(
        &self,
    ) -> Result<Option<(zone::ZoneId, ThawRecord, String)>, CommandError> {
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        let Some(record) = self.recorded_generation(revision)? else {
            return Ok(None);
        };
        for thaw in &record.thaws {
            let Ok(zone) = zone::ZoneId::new(&thaw.zone) else {
                continue;
            };
            let Some(marks) = record
                .journals
                .iter()
                .find(|marks| marks.zone == zone.as_str())
            else {
                continue;
            };
            let held = std::fs::read(self.journal_path(&zone))
                .ok()
                .and_then(|bytes| zone::journal::read(&bytes).ok())
                .is_some_and(|reading| self.thaw_resolved(&zone, revision, marks, thaw, &reading));
            if !held {
                return Ok(Some((
                    zone,
                    thaw.clone(),
                    format!(
                        "revision {revision} thaws the zone, and its journal does not hold the \
                         thaw"
                    ),
                )));
            }
        }
        Ok(None)
    }

    /// Whether the thaw `thaw` that generation `revision` commits with the marks `marks` no
    /// longer waits on the journal of `reading`. The journal holds it, or the ledger records the
    /// journal as the current journal of the zone, which no recorded journal replaces, and either
    /// records a path of cuts and remakes from the journal of the thaw to it, or records it as a
    /// cut or a remake made while generation `revision` or a later one ran. A cut that keeps the
    /// thaw holds it under the id of the cut, and an explicit remake or cut of the zone ends the
    /// wait for good. A replacement that only the header of the file claims, a journal that the
    /// ledger does not record, and a journal that a later one replaces keep the wait.
    fn thaw_resolved(
        &self,
        zone: &zone::ZoneId,
        revision: u64,
        marks: &crate::generation::ZoneMarks,
        thaw: &ThawRecord,
        reading: &zone::journal::Reading,
    ) -> bool {
        if holds_thaw(reading, marks, thaw) {
            return true;
        }
        let file = reading.header.id.octets();
        let origin = marks.base.journal;
        if file == origin {
            return false;
        }
        let Ok(rows) = self.control.journals_of(zone.as_str(), &[file, origin]) else {
            return false;
        };
        let of_zone = |row: &&state::ZoneJournal| {
            row.row
                .zone
                .as_deref()
                .is_none_or(|other| other == zone.as_str())
        };
        // The file is the current journal: no journal of the zone that the ledger records
        // replaces it.
        if rows
            .iter()
            .filter(of_zone)
            .any(|row| row.replaces.is_some_and(|(from, _)| from == file))
        {
            return false;
        }
        let Some(current) = rows.iter().filter(of_zone).find(|row| row.journal == file) else {
            return false;
        };
        // A cut or a remake of the zone that the ledger records since the thaw: the operator made a
        // journal that the zone can use.
        if current.replaces.is_some() && current.first_revision.is_some_and(|made| made >= revision)
        {
            return true;
        }
        // A path back from the file to the journal of the thaw, every step a row of the ledger.
        let mut at = file;
        let mut seen = std::collections::HashSet::new();
        while seen.insert(at) {
            let Some(row) = rows.iter().filter(of_zone).find(|row| row.journal == at) else {
                return false;
            };
            let Some((from, _)) = row.replaces else {
                return false;
            };
            if from == origin {
                return true;
            }
            at = from;
        }
        false
    }

    /// Refuse a change while a thaw waits for the start ([`ConfigManager::waiting_thaw`]).
    pub(super) fn no_waiting_thaw(&self) -> Result<(), CommandError> {
        match self.waiting_thaw()? {
            Some((zone, why)) => Err(CommandError::Invalid(ConfigError::invalid(
                &self.roots.config.path,
                "configuration",
                format!(
                    "a thaw of zone {zone} waits for the start to append it ({why}), so no \
                     change of the configuration comes before it. Restart the server: the start \
                     appends the thaw"
                ),
            ))),
            None => Ok(()),
        }
    }
}

/// What a journal says of a thaw that a generation commits ([`ConfigManager::append_waiting_thaw`]).
enum Waits {
    /// The thaw is appended now, at this place, with the digest of the journal after it.
    Appended(state::JournalPlace, [u8; 32]),
    /// The journal holds the thaw already.
    Holds,
    /// The journal does not wait for the thaw, for this reason, and takes it not.
    Not(String),
}

/// Whether the journal of `reading` holds the thaw `thaw`, whose marks are `marks`: it is the
/// journal that the marks name, and it holds the transaction of the mark, or a prune moved its
/// base past it.
fn holds_thaw(
    reading: &zone::journal::Reading,
    marks: &crate::generation::ZoneMarks,
    thaw: &ThawRecord,
) -> bool {
    let id = reading.header.id.octets();
    id == marks.base.journal
        && thaw.mark(id).is_ok_and(|mark| {
            reading.header.base >= mark.sequence
                || reading.transactions.iter().any(|(transaction, checksum)| {
                    transaction.sequence == mark.sequence && *checksum == mark.checksum
                })
        })
}

#[cfg(test)]
thread_local! {
    /// Set by a test to put another journal of the zone, with the same transactions and another
    /// id, in place of its journal before the next append of a thaw.
    pub(super) static REPLACE_BEFORE_THAW_APPEND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The journal at `path` written again with another id, for a test.
#[cfg(test)]
fn replace_journal_for_a_test(path: &std::path::Path) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let Ok(reading) = zone::journal::read(&bytes) else {
        return;
    };
    let mut out = Vec::new();
    zone::journal::Header {
        id: zone::journal::JournalId::new([0x55; 16]),
        ..reading.header
    }
    .write(&mut out);
    for (transaction, _) in &reading.transactions {
        if transaction.write(&mut out).is_err() {
            return;
        }
    }
    let _ = std::fs::write(path, out);
}

#[cfg(test)]
thread_local! {
    /// Set by a test to fail the next append of a thaw.
    pub(super) static FAIL_THAW_APPEND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The records of `zone`, written out and in order, the records it serves apart from the records
/// turned off, so two zones compare by their records alone: the layout, the comments and the order
/// of the file say nothing, and a record turned on or off is a change.
fn records_of(zone: &zone::Zone) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let written = |records: &mut dyn Iterator<Item = &dns_proto::Record<'static>>| {
        let mut out: Vec<Vec<u8>> = records
            .map(|record| {
                let mut bytes = Vec::new();
                // A record that does not write is held by its debug form, which still differs
                // where the records do.
                if record.write(&mut bytes).is_err() {
                    bytes = format!("{record:?}").into_bytes();
                }
                bytes
            })
            .collect();
        out.sort_unstable();
        out
    };
    (
        written(&mut zone.holds()),
        written(&mut zone.turned_off().iter()),
    )
}

/// The refusal of a thaw of `zone`, naming its `zone.toml` in the config root.
fn refused(manager: &ConfigManager, zone: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(zone.as_str())
            .join(crate::zones::META),
        "thaw",
        format!("zone {zone} takes no thaw: {problem}"),
    ))
}
