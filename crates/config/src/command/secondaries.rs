//! The refusals of the applier that keep a secondary zone and a catalog zone out of what they
//! cannot hold: a revision with a new secondary or a new catalog zone at an id that holds a trace
//! of a journal, and each journal command onto either. A revision with a local root is refused
//! where the manager keeps that kind refused, and so is a revision with a secondary catalog zone.
//!
//! A secondary takes its records from its primaries alone, so no writer of this server makes a
//! journal under its id: an update, a change of records, the record of an ACME challenge, the
//! expiry sweep, a move of its serial, a freeze, a thaw and a checkpoint are each refused. A
//! journal that comes under its id from outside stops the zone, and nothing reads it. Each writer asks under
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
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod secondary_catalog_tests;
use crate::error::ConfigError;

impl ConfigManager {
    /// The refusal of a revision whose files `files` hold a new catalog zone with a trace of a
    /// journal under its id. It names the `zone.toml` of the first. Every write of a revision passes
    /// here, a hand edit and an adoption too.
    pub(in crate::command) fn refuse_catalogs(
        &self,
        files: &crate::generation::FileSet,
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        let catalogs = crate::zones::catalogs_in_set(root, files).map_err(CommandError::Invalid)?;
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

    /// The refusal of a revision that holds the secondary zones `secondaries`, where one is new at
    /// an id that holds a trace of a journal. It names the `zone.toml` of the first. Every write of
    /// a revision passes here, a hand edit and an adoption too.
    pub(in crate::command) fn refuse_secondaries_over_journals(
        &self,
        secondaries: &[crate::zones::SecondaryZone],
    ) -> Result<(), CommandError> {
        // A new secondary, or a zone that turns into one, at an id that holds a trace of a journal
        // of a primary: the records of a secondary come from its primaries, and the start replays
        // no journal onto it, so nothing says what that journal holds. A secondary that the
        // revision that runs holds at its id already is left to the stop of the start, as for a
        // catalog zone.
        for secondary in secondaries {
            let id = secondary.id();
            if self.journalless(id)? == Some(Journalless::Secondary) {
                continue;
            }
            if let Some(trace) = self.journal_trace(id) {
                return Err(CommandError::Invalid(ConfigError::invalid(
                    &self.meta_path(id),
                    "kind",
                    journalless_with_journal(Journalless::Secondary, id, &trace),
                )));
            }
        }
        Ok(())
    }

    /// The reason of the stop of zone `id` of `unserved`, where it is a catalog zone or a secondary
    /// over a trace of a journal under its id: the start and the reading of a generation stop it,
    /// and read nothing of that place as its journal.
    pub(in crate::command) fn over_a_journal(
        &self,
        unserved: &crate::Unserved,
        id: &zone::ZoneId,
    ) -> Option<String> {
        let kind = Journalless::in_unserved(unserved, id)?;
        let trace = self.journal_trace(id)?;
        Some(journalless_with_journal(kind, id, &trace))
    }

    /// The refusal of a revision whose files `files` hold a local root, where this manager does not
    /// take the kind ([`ConfigManager::with_local_roots`]). It names the `zone.toml` of the first.
    /// Every write of a revision passes here, a hand edit and an adoption too.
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

    /// The refusal of a revision whose files `files` hold a secondary catalog zone, where this
    /// manager does not take the kind ([`ConfigManager::with_secondary_catalogs`]). It names the
    /// `zone.toml` of the first. Every write of a revision passes here, a hand edit and an adoption
    /// too.
    pub(in crate::command) fn refuse_secondary_catalogs(
        &self,
        files: &crate::generation::FileSet,
    ) -> Result<(), CommandError> {
        if self.takes.secondary_catalogs {
            return Ok(());
        }
        let root = &self.roots.config.path;
        let ids =
            crate::zones::secondary_catalogs_in_set(root, files).map_err(CommandError::Invalid)?;
        let ids: Vec<&zone::ZoneId> = ids.iter().collect();
        crate::zones::refuse_unserved_kind(root, crate::zones::SECONDARY_CATALOG, &ids)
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

    /// The refusal of a checkpoint of zone `id` where the published view, or the revision
    /// `revision` that runs, holds it as the local root, naming `kind` of its `zone.toml`. The
    /// local root keeps no journal, so nothing folds. Asked under the lock of the applier, before
    /// any work on a journal, so a revision that makes the zone the local root after the check of
    /// the route cannot reach a journal left under its id.
    pub(in crate::command) fn refuse_onto_local_root(
        &self,
        id: &zone::ZoneId,
        revision: u64,
    ) -> Result<(), CommandError> {
        let published = self.live.as_ref().is_some_and(|live| {
            live.snapshot()
                .local_root
                .as_ref()
                .is_some_and(|local| local.id() == id)
        });
        let meta = std::path::Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let running = matches!(
            self.file_of(revision, &meta),
            Ok(Some(bytes)) if std::str::from_utf8(&bytes)
                .is_ok_and(|text| crate::zones::says_kind(text, crate::zones::LOCAL_ROOT))
        );
        if !published && !running {
            return Ok(());
        }
        Err(CommandError::Invalid(ConfigError::invalid(
            &self.meta_path(id),
            "kind",
            format!(
                "zone {id} is the local root, a copy of the root zone that the resolver keeps, so \
                 it keeps no journal"
            ),
        )))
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
/// primary zone found `trace` ([`journalless_with_journal`]).
pub(in crate::command) fn catalog_with_journal(
    id: &zone::ZoneId,
    trace: &super::stub_trace::Trace,
) -> String {
    journalless_with_journal(Journalless::Catalog, id, trace)
}

/// The words of the refusal of zone `id` of the kind `kind`, at an id where the look for a journal
/// of a primary zone found `trace`. The server replays no journal onto a zone of either kind, so
/// nothing may say what such a journal holds. The way out follows the trace: another id for a
/// journal under this one, nothing that an id changes for history that every id meets, and a look
/// again for a look that failed.
pub(in crate::command) fn journalless_with_journal(
    kind: Journalless,
    id: &zone::ZoneId,
    trace: &super::stub_trace::Trace,
) -> String {
    use super::stub_trace::Trace;
    let (noun, records) = match kind {
        Journalless::Catalog => (
            "catalog zone",
            "The server builds the records of a catalog zone",
        ),
        Journalless::Secondary => (
            "secondary zone",
            "The server copies the records of a secondary zone from its primaries",
        ),
    };
    let way_out = match trace {
        Trace::Found(_) => format!(
            "Make the {noun} under another id. The journal stays under this id when the zone is \
             deleted"
        ),
        Trace::Untied(_) => format!(
            "That history of a journal is tied to no zone, so every id meets it, and another id \
             does not help: no {noun} is made until that history is gone"
        ),
        Trace::Failed(_) => String::from(
            "The look for a journal under this id failed, so nothing says that none is there. Try \
             again once the ledger and the state root read",
        ),
    };
    format!(
        "zone {id}: this {noun} is at an id that holds the journal of a primary zone (found: {}). \
         {records} and replays no journal onto it. {way_out}",
        trace.words()
    )
}
