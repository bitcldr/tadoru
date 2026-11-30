//! The refusals of the applier that keep a secondary zone out of what it cannot hold yet: a
//! revision with a secondary, where the manager keeps the kind refused.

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
