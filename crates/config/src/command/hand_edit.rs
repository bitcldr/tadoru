//! The refusal of a hand edit that a zone cannot take (`09-authoritative-zones/06-freeze-thaw.md`).
//!
//! A dynamic zone lives in its files and in the transactions of its journal after the base. An edit
//! of its records by hand starts from a file that can lack those transactions, and the replay of
//! the journal onto the edited file can apply an update twice or bring back a record that the edit
//! removed. So the command applier refuses such an edit, and names the freeze, which writes the
//! journal into the file first. A frozen zone takes its edits in the configuration root, and its
//! thaw imports them, so a command that changes a file of a frozen zone is refused too.

use std::path::{Path, PathBuf};

use super::freeze::Held;
use super::remake::Work;
use super::updates::ReadFor;
use super::{CommandError, ConfigManager, Payload};
use crate::error::ConfigError;
use crate::generation::{ConfigGeneration, FileSet};

#[cfg(test)]
thread_local! {
    /// Whether this thread skips the check ([`uncheck_hand_edits`]).
    static HAND_EDITS_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Skip the check for the rest of this test. A test of the marks of a journal across a hand edit
/// of a dynamic zone, or of a generation that changes a frozen zone, reaches those paths through
/// a command that the check refuses in production. A rollback, a restore and a static zone still
/// reach them, so the tests stay, with this call.
#[cfg(test)]
pub(crate) fn uncheck_hand_edits() {
    HAND_EDITS_UNCHECKED.with(|unchecked| unchecked.set(true));
}

impl ConfigManager {
    /// Refuse `payload` where it changes a file of a frozen zone, against the running revision
    /// `current` and the file set `files` that the command makes. It runs before the files are
    /// checked, so a broken edit of a frozen zone meets the freeze rather than a parse error.
    ///
    /// A zone that the running generation does not hold is made, and passes: a zone made over a
    /// journal that ends in a freeze is published frozen. Any other zone with a file in the payload
    /// is refused where it is frozen, and a command that deletes it whole says to thaw it first.
    /// Before the first replay of a process, a journal that does not say whether its zone is frozen
    /// refuses a command that keeps the zone. A rollback is refused where it changes a file of a
    /// frozen zone, and where the record of the running revision cannot be read or names another
    /// revision, so that nothing proves that it leaves the files of a frozen zone.
    ///
    /// A stub zone that runs takes the rule of a stub first ([`ConfigManager::stub_rule`],
    /// decisions 14 and 130): its deletion passes, and a change of its settings alone passes where
    /// no journal left a trace under its id and is refused where one did.
    pub(super) fn check_frozen(
        &self,
        payload: &Payload,
        current: Option<u64>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(current) = current else {
            return Ok(());
        };
        let parent = self.recorded_generation(current).ok().flatten();
        if let Payload::Rollback { .. } = payload {
            return self.check_rollback(parent.as_ref(), current, files);
        }
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        let ids: std::collections::BTreeSet<zone::ZoneId> =
            edited.iter().filter_map(|path| zone_of(path)).collect();
        let mut created = Vec::new();
        for id in ids {
            let meta = Path::new(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::zones::META);
            if let Some(parent) = &parent
                && !parent.manifest.iter().any(|entry| entry.path == meta)
            {
                if files.contains_key(&meta) {
                    created.push(id);
                }
                continue;
            }
            let stays = files.contains_key(&meta);
            if let Some(rule) = self.stub_rule(payload, parent.as_ref(), Some(files), &id) {
                rule?;
                continue;
            }
            match self.files_held(&id) {
                Held::Frozen(_) if stays => {
                    return Err(frozen(
                        self,
                        &id,
                        &format!(
                            "zone {id} is frozen: edit the files in the configuration root, then \
                             tadoru zone thaw {id}"
                        ),
                    ));
                }
                Held::Frozen(_) => {
                    return Err(frozen(
                        self,
                        &id,
                        &format!(
                            "zone {id} is frozen: thaw it first with tadoru zone thaw {id}, then \
                             delete it"
                        ),
                    ));
                }
                // Before the replay of a process that holds the serial witness, every zone with a
                // journal waits for the replay to read it, for each writer of its files (A-001,
                // decision 93).
                Held::Unread(why) if self.holds_witness() => {
                    let what = match stays {
                        true => "takes no change of its files",
                        false => "is not deleted",
                    };
                    return Err(refusal(self, &id, &unreplayed(&id, what, &why)));
                }
                Held::Unread(why) if stays => {
                    return Err(refusal(
                        self,
                        &id,
                        &format!(
                            "zone {id} takes no hand edit: its journal does not say whether the \
                             zone is frozen ({why}). Bring its journal back first, for example \
                             with tadoru zone journal cut or tadoru zone journal remake"
                        ),
                    ));
                }
                // A zone whose freeze state is in doubt can be frozen, so a command meets the hold
                // of its files as it meets a freeze, before and after the replay (decision 93).
                Held::Doubted(way_out) => {
                    let what = match stays {
                        true => "takes no change of its files",
                        false => "is not deleted",
                    };
                    return Err(refusal(self, &id, &doubted(&id, what, &way_out)));
                }
                Held::Unread(_) | Held::Free => {}
            }
        }
        match (&parent, created.first()) {
            (Some(parent), Some(new)) => self.check_no_vanished(parent, new),
            _ => Ok(()),
        }
    }

    /// Refuse `payload` where the applier refuses it for a frozen zone, or as a hand edit of a
    /// zone that takes updates, where revision `base` still runs, under the lock of the applier.
    /// It applies and records nothing, and gives [`CommandError::Moved`] where another revision
    /// runs.
    ///
    /// For a route whose change is the same files again, which [`ConfigManager::submit_on`]
    /// answers as no change before it makes either check: the import of the same text into a
    /// zone (ADR-150). Review found such an import of a frozen zone, and of a zone that takes
    /// updates, answered 200 rather than refused.
    pub fn check_zone_edit_on(&self, payload: &Payload, base: u64) -> Result<(), CommandError> {
        let _applying = self.hold_applying()?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        if current != Some(base) {
            return Err(CommandError::Moved { base });
        }
        let mut files = self.files_of(base)?;
        super::apply_payload(payload, &mut files, &self.roots)?;
        self.check_frozen(payload, current, &files)?;
        let parent = self.recorded_generation(base)?;
        self.check_hand_edit(payload, parent.as_ref(), &files)
    }

    /// Refuse `payload` where it touches a file of a zone that the running revision `current`
    /// holds and that is frozen, before its files are built. The applier calls it where the files
    /// do not build, so a change of a frozen zone meets the freeze first, as [`check_frozen`] says.
    /// A rollback meets the blind check where the running record does not read. A stub zone of the
    /// running record takes the rule of a stub first, as in [`check_frozen`].
    ///
    /// [`check_frozen`]: ConfigManager::check_frozen
    pub(super) fn check_frozen_touched(
        &self,
        payload: &Payload,
        current: Option<u64>,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(current) = current else {
            return Ok(());
        };
        let parent = self.recorded_generation(current).ok().flatten();
        // A rollback whose running record does not read, which is often why its files do not
        // build: the blind check, from the running directory, as [`check_frozen`] makes it. Review
        // found such a rollback over a frozen zone answered as a record that does not read.
        if let Payload::Rollback { .. } = payload {
            return match parent {
                Some(_) => Ok(()),
                None => self.check_rollback(None, current, &FileSet::new()),
            };
        }
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        let ids: std::collections::BTreeSet<zone::ZoneId> =
            edited.iter().filter_map(|path| zone_of(path)).collect();
        for id in ids {
            let meta = Path::new(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::zones::META);
            if let Some(parent) = &parent
                && !parent.manifest.iter().any(|entry| entry.path == meta)
            {
                continue;
            }
            if let Some(rule) = self.stub_rule(payload, parent.as_ref(), None, &id) {
                rule?;
                continue;
            }
            match self.files_held(&id) {
                Held::Frozen(_) => {
                    return Err(frozen(
                        self,
                        &id,
                        &format!(
                            "zone {id} is frozen: edit the files in the configuration root, then \
                             tadoru zone thaw {id}"
                        ),
                    ));
                }
                Held::Doubted(way_out) => {
                    return Err(refusal(
                        self,
                        &id,
                        &doubted(&id, "takes no change of its files", &way_out),
                    ));
                }
                Held::Unread(why) if self.holds_witness() => {
                    return Err(refusal(
                        self,
                        &id,
                        &unreplayed(&id, "takes no change of its files", &why),
                    ));
                }
                Held::Unread(_) | Held::Free => {}
            }
        }
        Ok(())
    }

    /// The rule of a stub zone for `payload` and zone `id` (decisions 14 and 130), or `None` where
    /// it does not apply and the checks of any zone follow. It applies where the payload deletes
    /// the zone whole, or changes its settings alone, as the routes of settings make it, and the
    /// zone runs as a stub: in the running generation `parent`, or where that record does not
    /// read, in `files`, the files that the command makes. A deletion passes, and keeps any journal
    /// under its id for the zone made next there, whose creation reads it: a journal that ends in
    /// a freeze publishes that zone frozen. A change of its settings is refused where a journal of
    /// a primary left any trace under its id, and passes where none did. Any other change of a
    /// stub's files meets the checks of any zone and the check of a hand edit, which refuse it.
    fn stub_rule(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: Option<&FileSet>,
        id: &zone::ZoneId,
    ) -> Option<Result<(), CommandError>> {
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        let deleted = deleted_whole(payload, &meta);
        // The two looks at the payload cost nothing, so they come before the read of the files.
        if !deleted && !settings_alone(payload, id) {
            return None;
        }
        let stub = match parent {
            Some(parent) => self.runs_as_stub(parent, id),
            None => files.is_some_and(|files| self.reads_as_stub(files, id)),
        };
        if !stub {
            return None;
        }
        if deleted {
            return Some(Ok(()));
        }
        Some(match self.journal_trace(id) {
            Some(trace) => Err(refusal(self, id, &stub_with_journal(id, &trace))),
            None => Ok(()),
        })
    }

    /// Whether `payload` changes the settings of a stub zone of the running generation `parent`
    /// that holds a trace of a journal, so that a change equal to the files that run still meets
    /// its refusal rather than the answer of no change (review R-SN-001).
    pub(super) fn meets_a_stub_trace(&self, payload: &Payload, parent: &ConfigGeneration) -> bool {
        let mut changes = Vec::new();
        edits_of(payload, &mut changes);
        let ids: std::collections::BTreeSet<zone::ZoneId> = changes
            .iter()
            .filter_map(|(path, _)| zone_of(path))
            .collect();
        ids.iter().any(|id| {
            matches!(
                self.stub_rule(payload, Some(parent), None, id),
                Some(Err(_))
            )
        })
    }

    /// Whether the running generation `parent` holds zone `id` as a stub zone, read with every
    /// check of a stub. Files that do not read say no, and the checks that follow refuse them.
    fn runs_as_stub(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        self.zone_files_in(parent, id)
            .is_ok_and(|held| self.reads_as_stub(&held, id))
    }

    /// Whether the files `files` hold zone `id` as a stub zone, read with every check of a stub.
    fn reads_as_stub(&self, files: &FileSet, id: &zone::ZoneId) -> bool {
        let root = &self.roots.config.path;
        crate::zones::parts_in_set(root, files, id)
            .is_ok_and(|parts| crate::zones::reads_as_stub(root, id, &parts))
    }

    /// The first trace of a journal under the id `id`, or `None` where there is none: a freeze
    /// state that is not free, a file in its place in the state root, whatever it holds, a row of
    /// the ledger of a journal that names the zone, or a statement of its freeze state, read from
    /// its own table. A look that fails is a trace, so the check fails safe (decision 14).
    fn journal_trace(&self, id: &zone::ZoneId) -> Option<String> {
        match self.files_held(id) {
            Held::Free => {}
            Held::Frozen(_) => return Some(String::from("a journal that ends in a freeze")),
            Held::Unread(why) => return Some(format!("a journal that is not read yet: {why}")),
            Held::Doubted(why) => return Some(format!("a freeze state in doubt: {why}")),
        }
        match std::fs::symlink_metadata(self.journal_path(id)) {
            Ok(_) => return Some(String::from("a journal file in the state root")),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Some(format!("a journal file that cannot be looked at: {error}"));
            }
            Err(_) => {}
        }
        match self.control.journals_of(id.as_str(), &[]) {
            Ok(journals)
                if journals
                    .iter()
                    .any(|journal| journal.row.zone.as_deref() == Some(id.as_str())) =>
            {
                return Some(String::from("a journal that the ledger records"));
            }
            Ok(_) => {}
            Err(error) => return Some(format!("a ledger that cannot be read: {error}")),
        }
        match self.control.holds_freeze_statement(id.as_str()) {
            Ok(true) => Some(String::from("a statement of its freeze state")),
            Ok(false) => None,
            Err(error) => Some(format!("a ledger that cannot be read: {error}")),
        }
    }

    /// Refuse the command that makes zone `new` where a frozen zone of the running generation
    /// `parent` has no directory in the configuration root: the new zone can be that zone moved
    /// and edited, which the watcher holds for the thaw (`Waiting`). A directory that cannot be
    /// looked at refuses it too.
    fn check_no_vanished(
        &self,
        parent: &ConfigGeneration,
        new: &zone::ZoneId,
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        let frozen = parent
            .manifest
            .iter()
            .filter(|entry| entry.path.ends_with(crate::zones::META))
            .filter_map(|entry| zone_of(&entry.path));
        for id in frozen {
            let held = self.files_held(&id);
            let doubted = match &held {
                Held::Frozen(_) => None,
                Held::Doubted(way_out) => Some(way_out.clone()),
                // Before the replay, a zone with a journal can still be frozen (A-001).
                Held::Unread(why) if self.holds_witness() => Some(format!(
                    "Nothing of it is taken before the replay of the start reads its journal \
                     ({why}): make the zone again once the start has replayed the journals"
                )),
                Held::Unread(_) | Held::Free => continue,
            };
            let there = super::freeze::directory_there(root, &id).map_err(|error| {
                refusal(
                    self,
                    &id,
                    &format!(
                        "zone {id} is frozen and its directory cannot be looked at ({error}), so \
                         zone {new} can be that zone moved. Make the directory readable, then \
                         make the zone"
                    ),
                )
            })?;
            if !there {
                let problem = match doubted {
                    None => format!(
                        "zone {new} is new while the directory of frozen zone {id} is gone from \
                         the configuration root, so it can be that zone moved. Move the directory \
                         back to zones/{id}/ and thaw it first with tadoru zone thaw {id}"
                    ),
                    Some(way_out) => format!(
                        "zone {new} is new while the directory of zone {id}, whose freeze state is \
                         not certain, is gone from the configuration root, so it can be that zone \
                         moved. Move the directory back to zones/{id}/ first. {way_out}"
                    ),
                };
                return Err(refusal(self, &id, &problem));
            }
        }
        Ok(())
    }

    /// Whether the directory of zone `id` in the configuration root is not there, or holds only
    /// files that the record of the projection names as this server's, so that no person moved a
    /// zone there. A directory that cannot be looked at, or a record that cannot be read, says no.
    fn owned_or_absent(&self, id: &zone::ZoneId) -> Result<bool, CommandError> {
        let root = &self.roots.config.path;
        let unread = |error: std::io::Error| {
            refusal(
                self,
                id,
                &format!("the directory of zone {id} cannot be looked at ({error})"),
            )
        };
        if !super::freeze::directory_there(root, id).map_err(unread)? {
            return Ok(true);
        }
        let Some(record) = crate::projected::Record::read(&self.roots.state.path).usable() else {
            return Ok(false);
        };
        // Through held directories, with no link followed and each file bounded, because this
        // runs under the lock of the applier: a pipe here held every command, a link read a file
        // outside the root, and a file of any size was read whole. Found by the plan pass of the
        // walk through held directories.
        let inside = Path::new(crate::zones::DIR).join(id.as_str());
        let looked = |refused: crate::walk::Refused| {
            let error = refused.into_config("zones");
            refusal(
                self,
                id,
                &format!("the directory of zone {id} cannot be looked at ({error})"),
            )
        };
        let top = crate::walk::Directory::root(root).map_err(looked)?;
        let zones = top
            .open(std::ffi::OsStr::new(crate::zones::DIR))
            .map_err(looked)?;
        let directory = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .map_err(looked)?;
        for name in directory.names().map_err(looked)? {
            let name = name.map_err(looked)?;
            let path = inside.join(&name);
            let Ok(bytes) = directory.read_file(&name, crate::max_bytes_of(&path)) else {
                return Ok(false);
            };
            if !record.matches(&path, Some(&bytes)) {
                return Ok(false);
            }
        }
        // The answer is about the directory at the path, so the names must still name what was
        // read: a zone directory replaced after its open was answered from the one moved away.
        directory
            .still_named(&zones, std::ffi::OsStr::new(id.as_str()))
            .map_err(looked)?;
        zones
            .still_named(&top, std::ffi::OsStr::new(crate::zones::DIR))
            .map_err(looked)?;
        Ok(true)
    }

    /// Refuse a rollback to the file set `files` that changes a file of a frozen zone of the
    /// running generation `parent`: the projection leaves such a file alone, so the zone would
    /// serve files that its directory in the configuration root does not show. With no `parent`,
    /// nothing proves which files the rollback changes, so each zone of the running revision
    /// `current` or of `files` that is frozen refuses it, and so does one whose journal does not
    /// say. Its zones are read from the directory of the running generation, and a directory that
    /// does not list refuses the rollback, because a frozen zone can be among them.
    fn check_rollback(
        &self,
        parent: Option<&ConfigGeneration>,
        current: u64,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        let Some(parent) = parent else {
            let blind = |id: &zone::ZoneId, why: &str| {
                format!(
                    "zone {id} {why}, and the record of the running revision cannot be read, so \
                     nothing proves that this rollback leaves its files: thaw it first with \
                     tadoru zone thaw {id}, then roll back"
                )
            };
            let generation = self.generations.directory(current);
            let running = generation.join(crate::zones::DIR);
            let unlisted = |error: ConfigError| {
                CommandError::Invalid(ConfigError::invalid(
                    &running,
                    "zones",
                    format!(
                        "does not list ({error}), and the record of the running revision cannot \
                         be read, so nothing proves that this rollback leaves the files of a \
                         frozen zone"
                    ),
                ))
            };
            let mut ids: std::collections::BTreeSet<zone::ZoneId> =
                files.keys().filter_map(|path| zone_of(path)).collect();
            // Through held directories, and `zones` looked at again once listed, so a link or a
            // directory swapped in at `zones` cannot hide a frozen zone of the running revision.
            // Found by review of the walk through held directories.
            let listed = |refused: crate::walk::Refused| unlisted(refused.into_config("zones"));
            let zones_name = std::ffi::OsStr::new(crate::zones::DIR);
            let top = crate::walk::Directory::root(&generation).map_err(listed)?;
            match top.open(zones_name) {
                Ok(zones) => {
                    for name in zones.names().map_err(listed)? {
                        if let Some(id) = name
                            .map_err(listed)?
                            .to_str()
                            .and_then(|name| zone::ZoneId::new(name).ok())
                        {
                            ids.insert(id);
                        }
                    }
                    zones.still_named(&top, zones_name).map_err(listed)?;
                }
                Err(crate::walk::Refused::Missing(_)) => {}
                Err(refused) => return Err(listed(refused)),
            }
            for id in ids {
                match self.files_held(&id) {
                    Held::Frozen(_) => return Err(frozen(self, &id, &blind(&id, "is frozen"))),
                    Held::Unread(why) => {
                        let why =
                            format!("has a journal that does not say whether it is frozen ({why})");
                        return Err(refusal(self, &id, &blind(&id, &why)));
                    }
                    Held::Doubted(way_out) => {
                        return Err(refusal(
                            self,
                            &id,
                            &format!(
                                "zone {id} has a freeze state that is not certain, and the record \
                                 of the running revision cannot be read, so nothing proves that \
                                 this rollback leaves its files: {way_out}"
                            ),
                        ));
                    }
                    Held::Free => {}
                }
            }
            return Ok(());
        };
        // A zone that the rollback makes again comes from a revision that ran, so it is no zone
        // moved. Only a directory of it in the configuration root that this server did not write
        // can be a frozen zone moved there, and only that refuses the rollback.
        let made: Vec<zone::ZoneId> = files
            .keys()
            .filter(|path| path.ends_with(crate::zones::META))
            .filter_map(|path| zone_of(path))
            .filter(|id| {
                let meta = Path::new(crate::zones::DIR)
                    .join(id.as_str())
                    .join(crate::zones::META);
                !parent.manifest.iter().any(|entry| entry.path == meta)
            })
            .collect();
        for new in made {
            if !self.owned_or_absent(&new)? {
                self.check_no_vanished(parent, &new)?;
            }
        }
        let mut ids: Vec<zone::ZoneId> = Vec::new();
        let before: std::collections::BTreeMap<&Path, [u8; 32]> = parent
            .manifest
            .iter()
            .map(|entry| (entry.path.as_path(), entry.digest))
            .collect();
        let paths = before
            .keys()
            .copied()
            .chain(files.keys().map(PathBuf::as_path));
        for path in paths {
            let after = files
                .get(path)
                .map(|(bytes, _)| crate::generation::digest_of(bytes));
            if before.get(path).copied() == after {
                continue;
            }
            if let Some(id) = zone_of(path)
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        for id in ids {
            match self.files_held(&id) {
                Held::Frozen(_) => {
                    return Err(frozen(
                        self,
                        &id,
                        &format!(
                            "zone {id} is frozen, and this rollback changes its files: thaw it \
                             first with tadoru zone thaw {id}, then roll back"
                        ),
                    ));
                }
                Held::Doubted(way_out) => {
                    return Err(refusal(
                        self,
                        &id,
                        &doubted(&id, "takes no rollback of its files", &way_out),
                    ));
                }
                Held::Unread(why) if self.holds_witness() => {
                    return Err(refusal(
                        self,
                        &id,
                        &unreplayed(&id, "takes no rollback of its files", &why),
                    ));
                }
                Held::Unread(_) | Held::Free => {}
            }
        }
        Ok(())
    }

    /// Refuse `payload` where it edits by hand a zone that cannot take the edit, against the
    /// running generation `parent` and the file set `files` that the command makes.
    ///
    /// A zone that the parent does not hold is created, and passes. A zone that the parent holds
    /// and `files` does not is deleted whole, and passes. Any other zone with a file in the payload
    /// stays. An edit of its records, a `ReplaceFile`, `CreateFile` or `DeleteFile` of a `*.zone`
    /// file or a new apex in `zone.toml`, is refused where the zone takes updates, or where its
    /// journal holds changes past the base of the parent, or does not read. A zone that the parent
    /// lists in `unmarked` serves its files with no replay, so it takes the edit. A change of the
    /// settings alone of a stub zone that runs passes, as [`ConfigManager::check_frozen`] let it
    /// through (decisions 14 and 130), and any other edit of a stub's files is refused, because
    /// a stub does not read as a zone with records. With no parent, nothing runs, and nothing is
    /// refused.
    pub(super) fn check_hand_edit(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        #[cfg(test)]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(parent) = parent else {
            return Ok(());
        };
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        // Each zone with a file in the payload, and whether one of its `*.zone` files is there.
        let mut zones: std::collections::BTreeMap<zone::ZoneId, bool> = Default::default();
        for path in &edited {
            if let Some(id) = zone_of(path) {
                let records = path
                    .extension()
                    .is_some_and(|extension| extension == "zone");
                *zones.entry(id).or_default() |= records;
            }
        }
        for (id, records) in zones {
            // A change of the settings of a stub zone, which [`ConfigManager::check_frozen`] let
            // through only where no journal left a trace under its id. A stub holds no records of
            // this server and takes no update, so a change of its settings repeats or undoes none.
            // Its new files meet every check of a revision all the same (review ZRP-P-001).
            if settings_alone(payload, &id) && self.runs_as_stub(parent, &id) {
                continue;
            }
            self.check_zone_edit(&id, records, parent, files)?;
        }
        Ok(())
    }

    /// [`ConfigManager::check_hand_edit`] of zone `id`, where `records` says whether the payload
    /// holds a `*.zone` file of it.
    fn check_zone_edit(
        &self,
        id: &zone::ZoneId,
        records: bool,
        parent: &ConfigGeneration,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        let meta = Path::new(crate::zones::DIR)
            .join(id.as_str())
            .join(crate::zones::META);
        if !parent.manifest.iter().any(|entry| entry.path == meta) {
            return Ok(());
        }
        let stays = files.contains_key(&meta);
        if !stays {
            return Ok(());
        }
        let root = &self.roots.config.path;
        let read = |set: &FileSet| {
            crate::zones::parts_in_set(root, set, id)
                .and_then(|parts| crate::zones::one(root, id, &parts))
                .map_err(|error| error.to_string())
        };
        // A zone of the running generation that does not read says nothing of what the edit
        // changes, so the edit is refused with the reason.
        let before = self
            .zone_files_in(parent, id)
            .map_err(|error| error.to_string())
            .and_then(|held| read(&held))
            .map_err(|error| {
                refusal(
                    self,
                    id,
                    &format!(
                        "zone {id} of the running revision does not read ({error}), so nothing \
                         says what this edit changes. Roll back to a revision that verifies, or \
                         restore from a backup"
                    ),
                )
            })?;
        let apex_moved = read(files).is_ok_and(|after| after.apex() != before.apex());
        if !records && !apex_moved {
            return Ok(());
        }
        let listed = parent.unmarked.iter().any(|listed| listed == id.as_str());
        let journal = self.journal_changes(id, parent, listed)?;
        if let Changes::Unbound = journal {
            return Ok(());
        }
        // A zone that this process stops, or whose journal does not read, takes no freeze, so the
        // refusal names the way back to a journal rather than the freeze.
        // The reason is taken out of the lock, which the check of the cut below must not hold.
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned();
        if let Some(reason) = stopped {
            // A journal that ends in a freeze takes no remake, and a stopped zone takes no thaw,
            // but a cut back to the freeze keeps it, so the next start finds the zone frozen
            // (review HE2-003). The message names the cut only where the cut works (FR2-001).
            let problem = match self.freeze_cut(id) {
                FreezeCut::Keeps => format!(
                    "zone {id} is stopped ({reason}) and its journal ends in a freeze, so it takes \
                     no hand edit. With the server stopped, cut the journal back to the freeze with \
                     tadoru zone journal cut {id}: the next start finds the zone frozen, and its \
                     thaw takes the edit"
                ),
                FreezeCut::Refused => format!(
                    "zone {id} is stopped ({reason}) and its journal ends in a freeze, so it takes \
                     no hand edit. No journal command keeps that freeze: a remake would drop it, \
                     and a cut at the freeze does not pass its checks. That is a known dead end, \
                     and restoring from a backup is the way out"
                ),
                FreezeCut::NoFreeze => format!(
                    "zone {id} is stopped ({reason}), so it takes no hand edit. Bring its journal \
                     back first, for example with tadoru zone journal cut or tadoru zone journal \
                     remake. Where the zone was frozen and the frame of its freeze is damaged or its \
                     journal is gone, no journal command keeps the freeze: that is a known dead end, \
                     and restoring from a backup is the way out"
                ),
            };
            return Err(refusal(self, id, &problem));
        }
        if let Changes::Unread(why) = &journal {
            return Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} takes no hand edit: its journal does not read ({why}), so nothing \
                     says whether it holds changes that its files lack. Bring its journal back \
                     first, for example with tadoru zone journal cut or tadoru zone journal remake"
                ),
            ));
        }
        if before.policy().is_some() {
            return Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} takes dynamic updates, and an edit of its records by hand could \
                     repeat or undo them, so freeze the zone first: tadoru zone freeze {id}. Then \
                     edit its files, and run tadoru zone thaw {id}"
                ),
            ));
        }
        match journal {
            Changes::None | Changes::Unbound | Changes::Unread(_) => Ok(()),
            Changes::Past => Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} holds changes from the API or ACME that are not in its files yet. \
                     They reach records.zone five minutes after the last change, so edit it \
                     then, or freeze the zone first: tadoru zone freeze {id}"
                ),
            )),
        }
    }

    /// What a cut does for the freeze in which the whole frames of the journal of zone `id` end.
    /// It keeps the freeze where every check of the cut passes ([`ConfigManager::cut_of`]) and its
    /// default point is that freeze (review FR2-001). The server can run here, so the zone is read
    /// with no write ([`ConfigManager::read_journal_command`], [`ReadFor::Generation`]). The cut,
    /// run later with the server stopped, reads it again.
    fn freeze_cut(&self, id: &zone::ZoneId) -> FreezeCut {
        let bytes = std::fs::read(self.journal_path(id)).ok();
        let Ok(Some(frozen)) = self.standing_freeze(id, bytes.as_deref()) else {
            return FreezeCut::NoFreeze;
        };
        let Ok(read) = self.read_journal_command(id, Work::Cut) else {
            return FreezeCut::Refused;
        };
        match self.cut_of(id, &read, None, ReadFor::Generation) {
            Ok(cut) if cut.at() == frozen.sequence => FreezeCut::Keeps,
            _ => FreezeCut::Refused,
        }
    }

    /// Whether the journal of zone `id` holds a change transaction past the point that its files
    /// hold under the running generation `parent` ([`ConfigManager::changes_in`]). A missing
    /// journal holds none. A zone that `listed` says the parent lists in `unmarked` is
    /// [`Changes::Unbound`] where the ledger gives it no anchor (ADR-079), and is read as any
    /// other zone where a remake or a cut anchored it.
    fn journal_changes(
        &self,
        id: &zone::ZoneId,
        parent: &ConfigGeneration,
        listed: bool,
    ) -> Result<Changes, CommandError> {
        let path = self.journal_path(id);
        let reading = if std::fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            None
        } else {
            match std::fs::read(&path)
                .map_err(|error| error.to_string())
                .and_then(|bytes| zone::journal::outline(&bytes).map_err(|error| error.to_string()))
            {
                Ok(reading)
                    if reading.header.zone == *id && reading.end == zone::journal::End::Whole =>
                {
                    Some(Ok(reading))
                }
                Ok(_) => Some(Err(
                    "it belongs to another zone or does not end whole".to_string()
                )),
                Err(why) => Some(Err(why)),
            }
        };
        if listed {
            let marks = parent
                .journals
                .iter()
                .find(|marks| marks.zone == id.as_str());
            let header = match &reading {
                Some(Ok(reading)) => Some(&reading.header),
                _ => None,
            };
            let anchored = self
                .chain_of_zone(id, parent.revision, marks, true, header)
                .map_err(CommandError::from)?;
            if anchored.is_none() {
                return Ok(Changes::Unbound);
            }
        }
        let reading = match reading {
            None => return Ok(Changes::None),
            Some(Err(why)) => return Ok(Changes::Unread(why)),
            Some(Ok(reading)) => reading,
        };
        Ok(match self.changes_in(id, parent, &reading)? {
            true => Changes::Past,
            false => Changes::None,
        })
    }
}

/// What the journal of a zone holds past the point that its files hold.
enum Changes {
    /// No change transaction, or no journal.
    None,
    /// At least one change transaction.
    Past,
    /// The journal does not read, for this reason, so nothing says.
    Unread(String),
    /// The zone is listed in `unmarked` with no anchor, so no replay crosses its files.
    Unbound,
}

/// What a cut does for the freeze in which the journal of a stopped zone ends
/// ([`ConfigManager::freeze_cut`]).
enum FreezeCut {
    /// No freeze that stands reads in the journal.
    NoFreeze,
    /// The cut at the freeze passes every check, and keeps it.
    Keeps,
    /// The journal ends in a freeze, and a cut at it does not pass its checks.
    Refused,
}

/// Every path that `payload` edits as a person does: writes, deletes, sets or unsets, the members of a
/// batch included. A thaw, a checkpoint and a rollback are no edit of this kind: the thaw and the
/// checkpoint carry the files that the server made for the zone, and a rollback puts back the
/// files of a revision that ran.
fn edited_paths<'a>(payload: &'a Payload, out: &mut Vec<&'a Path>) {
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    out.extend(changes.into_iter().map(|(path, _)| path));
}

/// The zone whose directory holds `path`, `zones/<id>/<file>`, or `None` for any other path.
/// Each of the three parts is a name: `zones/<id>/..` names no file of a zone, so it reads no
/// journal, and the check of the files refuses the path.
fn zone_of(path: &Path) -> Option<zone::ZoneId> {
    use std::path::Component::Normal;
    let mut parts = path.components();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Normal(first)), Some(Normal(id)), Some(Normal(_)), None)
            if first == crate::zones::DIR =>
        {
            zone::ZoneId::new(id.to_str()?).ok()
        }
        _ => None,
    }
}

/// The refusal of a hand edit of zone `id`, naming its directory in the configuration root.
fn refusal(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(refused(manager, id, problem))
}

/// The words of a refusal of zone `id`, whose freeze state is in doubt (decision 93): `what` it
/// takes not, then the way out of its stop, `way_out`.
fn doubted(id: &zone::ZoneId, what: &str, way_out: &str) -> String {
    format!("zone {id} {what} while its freeze state is not certain: {way_out}")
}

/// The words of a refusal of zone `id` before the replay of a process that holds the serial
/// witness has read its journal: `what` it takes not, and `why` it waits (A-001, decision 93).
fn unreplayed(id: &zone::ZoneId, what: &str, why: &str) -> String {
    format!(
        "zone {id} {what} before the replay of the start reads its journal ({why}). Try again once \
         the start has replayed the journals"
    )
}

/// The words of the refusal of a change of the stub `id`, which holds `trace` of a journal of a
/// primary zone under its id (decision 14). A thaw takes no stub, so the way out is its deletion,
/// which keeps the journal, and the zone made again.
fn stub_with_journal(id: &zone::ZoneId, trace: &str) -> String {
    format!(
        "zone {id}: this stub holds the journal of a primary zone; delete the stub first, then \
         make the zone again (found: {trace}). A stub made again under this id holds the same \
         journal, so it takes its settings when it is made and no change of them after, until that \
         journal is deleted, which this build cannot do yet"
    )
}

/// Whether every change of `payload` to a file of zone `id` is a `Set` or an `Unset` of its
/// `zone.toml`, as the routes of settings make it, with one change at least.
fn settings_alone(payload: &Payload, id: &zone::ZoneId) -> bool {
    let meta = Path::new(crate::zones::DIR)
        .join(id.as_str())
        .join(crate::zones::META);
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    let mut seen = false;
    for (path, edit) in changes {
        if zone_of(path).as_ref() != Some(id) {
            continue;
        }
        if edit != Edit::Setting || path != meta {
            return false;
        }
        seen = true;
    }
    seen
}

/// How a payload changes one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    /// A `Set` or an `Unset` of one setting.
    Setting,
    /// A `ReplaceFile` or a `CreateFile`.
    Whole,
    /// A `DeleteFile`.
    Delete,
}

/// Each path that `payload` changes, in its order, and how.
fn edits_of<'a>(payload: &'a Payload, out: &mut Vec<(&'a Path, Edit)>) {
    match payload {
        Payload::Set { path, .. } | Payload::Unset { path, .. } => out.push((path, Edit::Setting)),
        Payload::ReplaceFile { path, .. } | Payload::CreateFile { path, .. } => {
            out.push((path, Edit::Whole));
        }
        Payload::DeleteFile { path } => out.push((path, Edit::Delete)),
        Payload::Batch(members) => {
            for member in members {
                edits_of(member, out);
            }
        }
        // A thaw is the way in of the edits of a frozen zone, and the rest change no file of a
        // zone by hand. Every variant is named, so a new one meets this `match`.
        Payload::Rollback { .. }
        | Payload::Checkpoint { .. }
        | Payload::Thaw { .. }
        | Payload::Adopt
        | Payload::ZoneUpdate { .. }
        | Payload::AcmeRecord(_)
        | Payload::RecordChange(_)
        | Payload::SerialMove { .. } => {}
    }
}

/// Whether `payload` deletes the file at `path` and does not make it again after.
fn deleted_whole(payload: &Payload, path: &Path) -> bool {
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    changes
        .iter()
        .rev()
        .find(|(changed, _)| *changed == path)
        .is_some_and(|(_, edit)| *edit == Edit::Delete)
}

/// The refusal of a change of the files of zone `id`, which is frozen: [`CommandError::Frozen`].
fn frozen(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Frozen(refused(manager, id, problem))
}

/// What a refusal of zone `id` says, naming its directory in the configuration root.
fn refused(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> ConfigError {
    ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::zones::DIR)
            .join(id.as_str()),
        "zones",
        problem.to_string(),
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_tests {
    use super::super::tests::manager;

    /// A pipe in the directory of a zone does not hold the look at whether a person moved a zone
    /// there: it is no file this server wrote, so the answer is no, at once. The read by path
    /// waited on the pipe for a writer, holding the lock of the applier.
    #[test]
    fn a_pipe_in_a_zone_directory_does_not_hold_the_look_at_it() {
        let (dir, manager) = manager();
        assert_eq!(manager.adopt(100).unwrap(), Some(1));
        // The look reads the files only where a record is there to compare them with.
        assert!(
            crate::projected::Record::read(&dir.path().join("state"))
                .usable()
                .is_some()
        );
        let zone = dir.path().join("config/zones/lab-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(zone.join("records.zone"))
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");

        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let id = zone::ZoneId::new("lab-arpa").unwrap();
            let _ = sent.send(
                manager
                    .owned_or_absent(&id)
                    .map_err(|error| error.to_string()),
            );
            drop(dir);
        });
        let answer = got
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the look waited on the pipe");
        assert_eq!(answer, Ok(false));
    }

    /// A manager whose running revision holds the zone `lab-arpa`, which this server wrote into
    /// the config root, so the look says the directory is its own.
    fn with_a_zone() -> (
        tempfile::TempDir,
        crate::command::ConfigManager,
        zone::ZoneId,
    ) {
        use crate::command::Payload;
        use crate::command::tests::command;
        let (dir, manager) = manager();
        assert_eq!(manager.adopt(100).unwrap(), Some(1));
        let create = |path: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content: content.into(),
        };
        manager
            .submit(
                command(
                    "c1",
                    Payload::Batch(vec![
                        create("zones/lab-arpa/zone.toml", "name = \"lab.arpa\"\n"),
                        create(
                            "zones/lab-arpa/records.zone",
                            "$TTL 300\n@ IN SOA ns.lab.arpa. admin.lab.arpa. ( 1 3600 600 604800 \
                             300 )\n@ IN NS ns.lab.arpa.\nns IN A 192.168.1.2\n",
                        ),
                    ]),
                ),
                200,
            )
            .unwrap();
        let id = zone::ZoneId::new("lab-arpa").unwrap();
        assert!(manager.owned_or_absent(&id).unwrap());
        (dir, manager, id)
    }

    /// The directory of a zone swapped for a link to a copy of itself before its open, or replaced
    /// by another directory after its open, is not answered as this server's. The look by path
    /// followed the link and read the copy, and a look that did not name the directory again
    /// answered from the directory moved away. Breaking both the open without a link and the look
    /// at the names again answers `true`.
    #[test]
    fn a_zone_directory_swapped_or_replaced_is_not_this_servers() {
        for (point, linked) in [
            (crate::walk::Point::Directory, true),
            (crate::walk::Point::File, false),
        ] {
            let (dir, manager, id) = with_a_zone();
            let zone = dir.path().join("config/zones/lab-arpa");
            let moved = dir.path().join("moved");
            let at = match point {
                crate::walk::Point::Directory => zone.clone(),
                _ => zone.join("zone.toml"),
            };
            let _hooked = {
                let mut once = true;
                crate::walk::hook(move |path, reached| {
                    if once && reached == point && path == at {
                        once = false;
                        std::fs::rename(&zone, &moved).unwrap();
                        if linked {
                            std::os::unix::fs::symlink(&moved, &zone).unwrap();
                        } else {
                            std::fs::create_dir(&zone).unwrap();
                        }
                    }
                })
            };
            let error = manager
                .owned_or_absent(&id)
                .expect_err("the swap was not seen")
                .to_string();
            let said = if linked {
                "symbolic link"
            } else {
                "changed while it was read"
            };
            assert!(error.contains(said), "{point:?}: {error}");
        }
    }

    /// A rollback with no record of the running revision lists the zones of the running
    /// generation through held directories, so its `zones` swapped for a link to an empty
    /// directory refuses the rollback rather than hide a frozen zone. The listing by path followed
    /// the link, found no zone and let the rollback through. Without the link the same check
    /// passes, for no zone of this revision is frozen.
    #[test]
    fn a_blind_rollback_refuses_a_zones_directory_that_is_a_link() {
        let (dir, manager, _id) = with_a_zone();
        let current = manager.generations.current().unwrap().unwrap();
        let none = crate::generation::FileSet::new();
        manager.check_rollback(None, current, &none).unwrap();

        let zones = manager.generations.directory(current).join("zones");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        std::fs::rename(&zones, dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&empty, &zones).unwrap();
        let error = manager
            .check_rollback(None, current, &none)
            .expect_err("a link hid the zones")
            .to_string();
        assert!(error.contains("symbolic link"), "{error}");
    }
}
