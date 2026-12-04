//! The refusals of the applier that keep a secondary zone out of what it cannot hold: a revision
//! with a secondary, where the manager keeps the kind refused, and each journal command onto a
//! secondary. A revision with a catalog zone or a local root is refused the same way, where the
//! manager keeps that kind refused.
//!
//! A secondary takes its records from its primaries alone, so no journal ever holds a trace under
//! its id: an update, a change of records, the record of an ACME challenge, the expiry sweep, a
//! move of its serial, a freeze, a thaw and a checkpoint are each refused. Each writer asks under
//! the lock of the applier, before it reads or writes anything for the command, so a revision that
//! makes the zone a secondary cannot land between the look and the write.

use crate::command::{CommandError, ConfigManager};

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_serial_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod catalog_tests;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_root_tests;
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
        if self.takes.secondaries {
            return Ok(());
        }
        let ids: Vec<&zone::ZoneId> = secondaries
            .iter()
            .map(crate::zones::SecondaryZone::id)
            .collect();
        crate::zones::refuse_unserved_kind(&self.roots.config.path, crate::zones::SECONDARY, &ids)
            .map_err(CommandError::Invalid)
    }

    /// The refusal of a revision whose files `files` hold a catalog zone, where this manager does
    /// not take the kind ([`ConfigManager::with_catalogs`]), and of one whose new catalog zone holds
    /// a trace of a journal under its id, whatever the switch. It names the `zone.toml` of the
    /// first. Every write of a revision passes here, as for a secondary zone.
    pub(in crate::command) fn refuse_catalogs(
        &self,
        files: &crate::generation::FileSet,
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        let catalogs = crate::zones::catalogs_in_set(root, files).map_err(CommandError::Invalid)?;
        if !self.takes.catalogs {
            let ids: Vec<&zone::ZoneId> = catalogs.iter().collect();
            crate::zones::refuse_unserved_kind(root, crate::zones::CATALOG, &ids)
                .map_err(CommandError::Invalid)?;
        }
        // A new catalog zone, or a zone that turns into one, at an id that holds a trace of a
        // journal of a primary: the server builds its records and replays no journal onto it, so
        // nothing says what that journal holds.
        // A catalog that the revision that runs holds at its id already is left to the stop of the
        // start, so one trace under it does not refuse every later revision, a rollback too.
        for id in &catalogs {
            if self.journalless(id)? == Some(Journalless::Catalog) {
                continue;
            }
            if let Some(trace) = self.journal_trace(id) {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &self.meta_path(id),
                    "kind",
                    catalog_with_journal(id, &trace),
                )));
            }
        }
        Ok(())
    }

    /// The refusal of a revision whose files `files` hold a local root, where this manager does not
    /// take the kind ([`ConfigManager::with_local_roots`]). It names the `zone.toml` of the first.
    /// Every write of a revision passes here, as for a secondary zone.
    pub(in crate::command) fn refuse_local_roots(
        &self,
        files: &crate::generation::FileSet,
    ) -> Result<(), CommandError> {
        if self.takes.local_roots {
            return Ok(());
        }
        let root = &self.roots.config.path;
        let ids = crate::zones::local_roots_in_set(root, files).map_err(CommandError::Invalid)?;
        let ids: Vec<&zone::ZoneId> = ids.iter().collect();
        crate::zones::refuse_unserved_kind(root, crate::zones::LOCAL_ROOT, &ids)
            .map_err(CommandError::Invalid)
    }

    /// The rows of the serial witness that a catalog zone of a set takes its serial from: the row
    /// of its apex as the judgment reads it, from the copy that each change of the rows stores, or
    /// none where this process holds no witness and no command of the witness opened its store.
    pub(in crate::command) fn rows(
        &self,
    ) -> impl Fn(&dns_proto::Name<'_>) -> Option<zone::Witnessed> {
        |apex| self.witness().witness_row(apex)
    }

    /// The kind of zone `id` in the revision that runs, where it is a kind that keeps no journal:
    /// a secondary or a catalog zone. From the ids that the published snapshot keeps beside its
    /// zones, in one step, where a revision is published, as under the lock it is the revision
    /// that runs. Where none is published yet, from the `zone.toml` of the running revision. A
    /// read that fails is an error, and never a zone of another kind, so a writer that cannot tell
    /// takes nothing.
    pub(in crate::command) fn journalless(
        &self,
        id: &zone::ZoneId,
    ) -> Result<Option<Journalless>, CommandError> {
        if let Some(live) = &self.live {
            let published = live.snapshot();
            if published.revision != crate::live::Live::NOTHING_PUBLISHED {
                return Ok(Journalless::in_snapshot(&published, id));
            }
        }
        let Some(revision) = self.generations.current().map_err(CommandError::Invalid)? else {
            return Ok(None);
        };
        let meta = std::path::Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let Some(bytes) = self.file_of(revision, &meta)? else {
            return Ok(None);
        };
        match std::str::from_utf8(&bytes) {
            Ok(text) if text.parse::<toml::Table>().is_ok() => Ok(Journalless::of_meta(text)),
            _ => Err(CommandError::Invalid(ConfigError::invalid(
                &self.meta_path(id),
                "kind",
                format!("of revision {revision} does not read, so the kind of the zone is unknown"),
            ))),
        }
    }

    /// Whether the revision that runs holds zone `id` as a secondary zone
    /// ([`ConfigManager::journalless`]).
    #[cfg(test)]
    pub(in crate::command) fn holds_secondary(
        &self,
        id: &zone::ZoneId,
    ) -> Result<bool, CommandError> {
        Ok(self.journalless(id)? == Some(Journalless::Secondary))
    }

    /// The refusal of a freeze, a thaw and a checkpoint of zone `id` where the revision that runs
    /// holds it as a zone that keeps no journal ([`ConfigManager::journalless`]), naming `kind` of
    /// its `zone.toml`. A kind that cannot be read refuses too.
    pub(in crate::command) fn refuse_onto_journalless(
        &self,
        id: &zone::ZoneId,
    ) -> Result<(), CommandError> {
        match self.journalless(id)? {
            None => Ok(()),
            Some(kind) => Err(CommandError::Invalid(ConfigError::invalid(
                &self.meta_path(id),
                "kind",
                kind.reason(id),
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

/// A kind of zone that keeps no journal, so each journal command onto it is refused: an update, a
/// change of records, the record of an ACME challenge, the expiry sweep, a move of its serial, a
/// freeze, a thaw and a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) enum Journalless {
    /// A secondary zone, whose records come from its primaries alone.
    Secondary,
    /// A catalog zone, whose records the server builds from the zones that name it.
    Catalog,
}

impl Journalless {
    /// The kind of zone `id` of `snapshot`, where it keeps no journal.
    pub(in crate::command) fn in_snapshot(
        snapshot: &crate::live::Snapshot,
        id: &zone::ZoneId,
    ) -> Option<Self> {
        Self::in_ids(&snapshot.secondaries, &snapshot.catalogs, id)
    }

    /// The kind of zone `id` of `unserved`, where it keeps no journal.
    pub(in crate::command) fn in_unserved(
        unserved: &crate::Unserved,
        id: &zone::ZoneId,
    ) -> Option<Self> {
        Self::in_ids(&unserved.secondaries, &unserved.catalogs, id)
    }

    /// The kind of zone `id` among the ids of the secondaries and of the catalog zones of a
    /// revision.
    fn in_ids(
        secondaries: &std::collections::HashSet<zone::ZoneId>,
        catalogs: &std::collections::HashSet<zone::ZoneId>,
        id: &zone::ZoneId,
    ) -> Option<Self> {
        if secondaries.contains(id) {
            return Some(Self::Secondary);
        }
        catalogs.contains(id).then_some(Self::Catalog)
    }

    /// The kind that the text of a `zone.toml` says, where it keeps no journal.
    fn of_meta(meta: &str) -> Option<Self> {
        if crate::zones::says_secondary(meta) {
            return Some(Self::Secondary);
        }
        crate::zones::says_catalog(meta).then_some(Self::Catalog)
    }

    /// The reason that zone `id`, of this kind, takes no journal command.
    pub(in crate::command) fn reason(self, id: &zone::ZoneId) -> String {
        match self {
            Self::Secondary => format!(
                "zone {id} is a secondary zone, whose records come from its primaries alone, so \
                 it keeps no journal"
            ),
            Self::Catalog => format!(
                "zone {id} is a catalog zone, whose records the server builds from the zones that \
                 name it, so it keeps no journal"
            ),
        }
    }
}

/// The words of the refusal of catalog zone `id`, at an id where the look for a journal of a
/// primary zone found `trace`. The server builds the records of a catalog zone and replays no
/// journal onto it, so nothing may say what such a journal holds. The way out follows the trace:
/// another id for a journal under this one, nothing that an id changes for history that every id
/// meets, and a look again for a look that failed.
pub(in crate::command) fn catalog_with_journal(
    id: &zone::ZoneId,
    trace: &super::stub_trace::Trace,
) -> String {
    use super::stub_trace::Trace;
    let way_out = match trace {
        Trace::Found(_) => "Make the catalog zone under another id, or delete the zone",
        Trace::Untied(_) => {
            "That history of a journal is tied to no zone, so every id meets it, and another id \
             does not help: no catalog zone is made until that history is gone"
        }
        Trace::Failed(_) => {
            "The look for a journal under this id failed, so nothing says that none is there. Try \
             again once the ledger and the state root read"
        }
    };
    format!(
        "zone {id}: this catalog zone is at an id that holds the journal of a primary zone (found: \
         {}). The server builds the records of a catalog zone and replays no journal onto it. \
         {way_out}",
        trace.words()
    )
}
