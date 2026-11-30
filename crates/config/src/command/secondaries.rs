//! The refusals of the applier that keep a secondary zone out of what it cannot hold: a revision
//! with a secondary, where the manager keeps the kind refused, and each journal command onto a
//! secondary.
//!
//! A secondary takes its records from its primaries alone, so no journal ever holds a trace under
//! its id: an update, a change of records, the record of an ACME challenge, the expiry sweep, a
//! move of its serial, a freeze, a thaw and a checkpoint are each refused. Each writer asks under
//! the lock of the applier, before it reads or writes anything for the command, so a revision that
//! makes the zone a secondary cannot land between the look and the write.

use crate::command::{CommandError, ConfigManager};
use crate::error::ConfigError;

impl ConfigManager {
    /// The refusal of a revision that holds the secondary zones `secondaries`, where this manager
    /// does not take the kind ([`ConfigManager::with_secondaries`]). It names the `zone.toml` of the
    /// first. Every write of a revision passes here, a hand edit and an adoption too, so a
    /// manager that keeps the kind refused never writes a revision with a secondary.
    pub(in crate::command) fn refuse_secondaries(
        &self,
        secondaries: &[crate::zones::SecondaryZone],
    ) -> Result<(), CommandError> {
        match secondaries.first() {
            Some(first) if !self.takes_secondaries => {
                Err(CommandError::Invalid(ConfigError::invalid(
                    &self.meta_path(first.id()),
                    "kind",
                    format!(
                        "is {:?}, a kind of zone that this build reads and does not serve yet. \
                         Delete the zone, or set kind = {:?}",
                        crate::zones::SECONDARY,
                        crate::zones::KIND
                    ),
                )))
            }
            _ => Ok(()),
        }
    }

    /// Why zone `id` takes no journal command, where the running revision holds it as a secondary
    /// zone, read from its `zone.toml` alone. `None` for every other zone, for a zone that the
    /// revision does not hold, and where no revision runs or the file does not read: the writer
    /// then judges the zone for its own reasons, and a zone whose `zone.toml` does not read takes
    /// no journal command there either.
    pub(in crate::command) fn secondary_refusal(&self, id: &zone::ZoneId) -> Option<String> {
        let revision = self.generations.current().ok().flatten()?;
        let meta = std::path::Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let bytes = self.file_of(revision, &meta).ok().flatten()?;
        let table: toml::Table = std::str::from_utf8(&bytes).ok()?.parse().ok()?;
        let kind = table.get("kind").and_then(toml::Value::as_str);
        (kind == Some(crate::zones::SECONDARY)).then(|| {
            format!(
                "zone {id} is a secondary zone, whose records come from its primaries alone, so \
                 it keeps no journal"
            )
        })
    }

    /// [`ConfigManager::secondary_refusal`] as a refusal of the configuration, naming `kind` of the
    /// `zone.toml` of `id`: for a freeze, a thaw and a checkpoint.
    pub(in crate::command) fn refuse_onto_secondary(
        &self,
        id: &zone::ZoneId,
    ) -> Result<(), CommandError> {
        match self.secondary_refusal(id) {
            None => Ok(()),
            Some(reason) => Err(CommandError::Invalid(ConfigError::invalid(
                &self.meta_path(id),
                "kind",
                reason,
            ))),
        }
    }

    /// The `zone.toml` of zone `id` in the config root, which a refusal names.
    fn meta_path(&self, id: &zone::ZoneId) -> std::path::PathBuf {
        self.roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META)
    }
}
