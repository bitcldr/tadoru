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
        if self.takes_secondaries {
            return Ok(());
        }
        let ids: Vec<&zone::ZoneId> = secondaries
            .iter()
            .map(crate::zones::SecondaryZone::id)
            .collect();
        crate::zones::refuse_unserved_kind(&self.roots.config.path, &ids)
            .map_err(CommandError::Invalid)
    }

    /// Whether the revision that runs holds zone `id` as a secondary zone. From the ids that the
    /// published snapshot keeps beside its zones, in one step, where a revision is published, as
    /// under the lock it is the revision that runs. Where none is published yet, from the
    /// `zone.toml` of the running revision. A read that fails is an error, and never a zone of
    /// another kind, so a writer that cannot tell takes nothing.
    pub(in crate::command) fn holds_secondary(
        &self,
        id: &zone::ZoneId,
    ) -> Result<bool, CommandError> {
        if let Some(live) = &self.live {
            let published = live.snapshot();
            if published.revision != crate::live::Live::NOTHING_PUBLISHED {
                return Ok(published.secondaries.contains(id));
            }
        }
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(false);
        };
        let meta = std::path::Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let Some(bytes) = self.file_of(revision, &meta)? else {
            return Ok(false);
        };
        match std::str::from_utf8(&bytes) {
            Ok(text) if text.parse::<toml::Table>().is_ok() => {
                Ok(crate::zones::says_secondary(text))
            }
            _ => Err(CommandError::Invalid(ConfigError::invalid(
                &self.meta_path(id),
                "kind",
                format!("of revision {revision} does not read, so the kind of the zone is unknown"),
            ))),
        }
    }

    /// The reason that zone `id`, a secondary zone, takes no journal command.
    pub(in crate::command) fn secondary_reason(id: &zone::ZoneId) -> String {
        format!(
            "zone {id} is a secondary zone, whose records come from its primaries alone, so it \
             keeps no journal"
        )
    }

    /// The refusal of a freeze, a thaw and a checkpoint of zone `id` where the revision that runs
    /// holds it as a secondary zone ([`ConfigManager::holds_secondary`]), naming `kind` of its
    /// `zone.toml`. A kind that cannot be read refuses too.
    pub(in crate::command) fn refuse_onto_secondary(
        &self,
        id: &zone::ZoneId,
    ) -> Result<(), CommandError> {
        match self.holds_secondary(id)? {
            false => Ok(()),
            true => Err(CommandError::Invalid(ConfigError::invalid(
                &self.meta_path(id),
                "kind",
                Self::secondary_reason(id),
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
