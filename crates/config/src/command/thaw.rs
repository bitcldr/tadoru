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
