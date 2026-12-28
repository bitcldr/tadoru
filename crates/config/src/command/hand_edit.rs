//! The refusal of a hand edit that a zone cannot take.
//!
//! A dynamic zone lives in its files and in the transactions of its journal after the base. An edit
//! of its records by hand starts from a file that can lack those transactions, and the replay of
//! the journal onto the edited file can apply an update twice or bring back a record that the edit
//! removed. So the command applier refuses such an edit, and names the freeze, which writes the
//! journal into the file first. A frozen zone takes its edits in the configuration root, and its
//! thaw imports them, so a command that changes a file of a frozen zone is refused too.

use std::path::{Path, PathBuf};

use super::damaged_kind::{Told, frozen_unread};
use super::stopped::remake::Work;
use super::stub_trace::{made_again, stub_with_journal};
use super::zone_files::freeze::Held;
use super::{CommandError, ConfigManager, Payload};
use crate::command::applying::Purpose;
use crate::generation::{ConfigGeneration, FileSet};
use settings::error::ConfigError;
use tadoru_core::Revision;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Whether this thread skips the check ([`uncheck_hand_edits`]).
    static HAND_EDITS_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Skip the check for the rest of this test. A test of the marks of a journal across a hand edit
/// of a dynamic zone, or of a generation that changes a frozen zone, reaches those paths through
/// a command that the check refuses in production. A rollback, a restore and a static zone still
/// reach them, so the tests stay, with this call.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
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
    /// A zone whose edit by hand waits for the clock takes no change of its files either.
    /// Before the first replay of a process, a journal that does not say whether its zone is frozen
    /// refuses a command that keeps the zone. A rollback is refused where it changes a file of a
    /// frozen zone, and where the record of the running revision cannot be read or names another
    /// revision, so that nothing proves that it leaves the files of a frozen zone. A rollback that
    /// makes a zone over a journal that ends in a freeze passes too, where neither the record of
    /// the running revision nor its directory holds the zone ([`ConfigManager::check_rollback`]).
    ///
    /// A stub zone that runs takes the rule of a stub first ([`ConfigManager::stub_rule`]): its
    /// deletion passes, and a change of its settings alone passes where no journal left a trace
    /// under its id and is refused where one did.
    ///
    /// `goes` is the zone that an override of its signing deletes. The person of it was told that a
    /// freeze can be lost, so a freeze state in doubt does not refuse the deletion of that zone. A
    /// zone that is frozen for certain is refused as in each other command.
    pub(super) fn check_frozen(
        &self,
        payload: &Payload,
        current: Option<Revision>,
        files: &FileSet,
        goes: Option<&zone::ZoneId>,
    ) -> Result<(), CommandError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(current) = current else {
            return Ok(());
        };
        let parent = self.recorded_generation(current).ok().flatten();
        self.check_clock_wait(payload, parent.as_ref(), Some(files))?;
        if let Payload::Rollback { .. } = payload {
            return self.check_rollback(parent.as_ref(), current.value(), files);
        }
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        let ids: std::collections::BTreeSet<zone::ZoneId> =
            edited.iter().filter_map(|path| zone_of(path)).collect();
        let mut created = Vec::new();
        for id in ids {
            let meta = Path::new(crate::ZONES_DIR)
                .join(id.as_str())
                .join(settings::zones::META);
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
            // The local root keeps no journal, so a journal under its id never freezes it, and
            // nothing waits for a replay onto it: an edit that keeps it a local root, or deletes
            // it, meets no freeze state. A change to another kind meets each check here, and the
            // trace check of [`ConfigManager::check_hand_edit`] after it.
            if let Some(parent) = &parent
                && self.local_root_in(parent, &id)
                && keeps_local_root(files, &id)
            {
                continue;
            }
            self.no_hand_edit_of_a_stub(parent.as_ref(), &id)?;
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
                // journal waits for the replay to read it, for each writer of its files.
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
                Held::Stopped(_) if stays => {
                    let what = "takes no change of its files";
                    return Err(refusal(self, &id, &self.says_stopped_in_freeze(&id, what)));
                }
                // The deletion passes, and the log and the route say what goes with it.
                Held::Stopped(_) => {}
                Held::Doubted(_) if !stays && goes == Some(&id) => {}
                // A zone whose freeze state is in doubt can be frozen, so a command meets the hold
                // of its files as it meets a freeze, before and after the replay.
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
        // The zone that a convert leaves is the source of the zone that it makes, not a frozen zone
        // moved by hand, and a stub that it leaves meets no check of its freeze state.
        let leaves = match payload {
            Payload::ConvertZone(convert) => Some(&convert.zone),
            _ => None,
        };
        match (&parent, created.first()) {
            (Some(parent), Some(new)) => self.check_no_vanished(parent, new, leaves),
            _ => Ok(()),
        }
    }

    /// Refuse `payload` where it changes a file of a zone whose edit by hand waits for the clock. The
    /// pass that takes that edit later takes the whole file, so it would undo this change. The
    /// commands of a pass never touch such a zone. `files` is what the command makes, where they
    /// build. A rollback with no record of the running revision `parent` can change each zone.
    fn check_clock_wait(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: Option<&FileSet>,
    ) -> Result<(), CommandError> {
        let waiting = self.zones_at_clock();
        if waiting.is_empty() {
            return Ok(());
        }
        let touched: Vec<zone::ZoneId> = match (payload, parent, files) {
            (Payload::Rollback { .. }, None, _) => waiting.iter().cloned().collect(),
            (Payload::Rollback { .. }, Some(_), None) => Vec::new(),
            (Payload::Rollback { .. }, Some(parent), Some(files)) => changed_zones(parent, files),
            _ => {
                let mut edited = Vec::new();
                edited_paths(payload, &mut edited);
                edited.iter().filter_map(|path| zone_of(path)).collect()
            }
        };
        match touched.iter().find(|id| waiting.contains(id)) {
            Some(id) => Err(refusal(self, id, &waits_for_the_clock(id))),
            None => Ok(()),
        }
    }

    /// Refuse `payload` where the applier refuses it for a frozen zone, or as a hand edit of a
    /// zone that takes updates, where revision `base` still runs, under the lock of the applier.
    /// It applies and records nothing, and gives [`CommandError::Moved`] where another revision
    /// runs.
    ///
    /// For a route whose change is the same files again, which [`ConfigManager::submit_on`]
    /// answers as no change before it makes either check: the import of the same text into a
    /// zone. Review found such an import of a frozen zone, and of a zone that takes
    /// updates, answered 200 rather than refused.
    pub fn check_zone_edit_on(
        &self,
        payload: &Payload,
        base: Revision,
    ) -> Result<(), CommandError> {
        let applying = self.hold_for(Purpose::Read)?;
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        if current != Some(base) {
            return Err(CommandError::Moved { base });
        }
        let mut files = self.files_of(base)?;
        super::apply_payload(payload, &mut files, &self.roots)?;
        self.check_frozen(payload, current, &files, None)?;
        let parent = self.recorded_generation(base)?;
        applying
            .locked()
            .check_hand_edit(payload, parent.as_ref(), &files)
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
        current: Option<Revision>,
    ) -> Result<(), CommandError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if HAND_EDITS_UNCHECKED.with(std::cell::Cell::get) {
            return Ok(());
        }
        let Some(current) = current else {
            return Ok(());
        };
        let parent = self.recorded_generation(current).ok().flatten();
        self.check_clock_wait(payload, parent.as_ref(), None)?;
        // A rollback whose running record does not read, which is often why its files do not
        // build: the blind check, from the running directory, as [`check_frozen`] makes it. Review
        // found such a rollback over a frozen zone answered as a record that does not read.
        if let Payload::Rollback { .. } = payload {
            return match parent {
                Some(_) => Ok(()),
                None => self.check_rollback(None, current.value(), &FileSet::new()),
            };
        }
        let mut edited = Vec::new();
        edited_paths(payload, &mut edited);
        let ids: std::collections::BTreeSet<zone::ZoneId> =
            edited.iter().filter_map(|path| zone_of(path)).collect();
        for id in ids {
            let meta = Path::new(crate::ZONES_DIR)
                .join(id.as_str())
                .join(settings::zones::META);
            if let Some(parent) = &parent
                && !parent.manifest.iter().any(|entry| entry.path == meta)
            {
                continue;
            }
            if let Some(rule) = self.stub_rule(payload, parent.as_ref(), None, &id) {
                rule?;
                continue;
            }
            self.no_hand_edit_of_a_stub(parent.as_ref(), &id)?;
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
                Held::Stopped(_) => {
                    let what = "takes no change of its files";
                    return Err(refusal(self, &id, &self.says_stopped_in_freeze(&id, what)));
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

    /// The rule of a stub zone for `payload` and zone `id`, or `None` where
    /// it does not apply and the checks of any zone follow. It applies where the payload deletes
    /// the zone whole, or changes its settings alone, as the routes of settings make it, and the
    /// zone runs as a stub: in the running generation `parent`, or where that record does not
    /// read, in `files`, the files that the command makes. A deletion passes, and keeps any journal
    /// under its id for the zone made next there, whose creation reads it: a journal that ends in
    /// a freeze publishes that zone frozen. A change of its settings is refused where a journal of
    /// a primary left any trace under its id, and passes where none did. Any other change of a
    /// stub's files meets the checks of any zone and the check of a hand edit, which refuse it.
    ///
    /// A convert out of a stub or out of a secondary passes for the zone that it leaves, as its
    /// deletion does, so no check of a freeze judges that zone and no refusal of it names a thaw:
    /// the convert looks for the trace itself, under its lock. It judges the zone by the running
    /// record `parent` alone, never by the files that the command makes, so with no record it is
    /// refused. The refusal of a hand edit of a stub is not reached for that zone either.
    fn stub_rule(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: Option<&FileSet>,
        id: &zone::ZoneId,
    ) -> Option<Result<(), CommandError>> {
        if let Payload::ConvertZone(convert) = payload {
            if convert.zone != *id {
                return None;
            }
            return match parent.map(|parent| (self.kind_in(parent, id), parent)) {
                Some((Running::Stub, _)) => Some(Ok(())),
                Some((Running::Primary, parent)) if self.secondary_in(parent, id) => Some(Ok(())),
                Some((Running::Primary, _)) => None,
                Some((Running::Unread(_), _)) | None => {
                    Some(Err(super::convert::unread_record_refusal(self, id)))
                }
            };
        }
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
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
            Some(trace) => Err(refusal(self, id, &stub_with_journal(id, trace.words()))),
            None => Ok(()),
        })
    }

    /// Refuse an edit of the files of zone `id` by hand where the running generation `parent` runs
    /// it as a stub: any change of a stub's files that neither deletes it whole nor changes its
    /// settings alone, which [`ConfigManager::stub_rule`] takes first. It comes before the freeze
    /// state, so the refusal is one before the replay and after it, and names no thaw, which takes
    /// no stub. A stub with a trace of a journal gets the words that name the deletion of the stub
    /// as the way out, and one with none the ways that a stub changes. With no `parent`, the checks
    /// of any zone follow.
    fn no_hand_edit_of_a_stub(
        &self,
        parent: Option<&ConfigGeneration>,
        id: &zone::ZoneId,
    ) -> Result<(), CommandError> {
        if !parent.is_some_and(|parent| self.runs_as_stub(parent, id)) {
            return Ok(());
        }
        let problem = match self.journal_trace(id) {
            Some(trace) => stub_with_journal(id, trace.words()),
            None => format!(
                "zone {id} is a stub zone, and a stub takes no edit of its files by hand. Change \
                 its settings with PATCH /api/zones/{id}, tadoru zone enable {id} or tadoru zone \
                 disable {id}, or delete it and make it again"
            ),
        };
        Err(refusal(self, id, &problem))
    }

    /// Whether `payload` changes the settings of a stub zone of the running generation `parent`
    /// that holds a trace of a journal, so that a change equal to the files that run still meets
    /// its refusal rather than the answer of no change.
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
    /// check of a stub. Files that do not read say no, and the checks that follow refuse them. What
    /// zone `id` is in the running generation `parent`, from its `zone.toml` alone, read as its
    /// record holds it ([`ConfigManager::file_of`]), so damage of its other files hides no stub. A
    /// zone that the record does not hold reads as a primary: nothing of it runs as a stub.
    pub(super) fn kind_in(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> Running {
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        match self.file_of(parent.revision, &meta) {
            Ok(Some(bytes)) => kind_of_meta(&bytes),
            Ok(None) => Running::Primary,
            Err(error) => Running::Unread(error.to_string()),
        }
    }

    /// Whether the running generation `parent` holds zone `id` as a secondary, by the `kind` of its
    /// `zone.toml` alone, read as [`ConfigManager::kind_in`] reads it. A file that does not read
    /// says no.
    fn secondary_in(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let Ok(Some(bytes)) = self.file_of(parent.revision, &meta) else {
            return false;
        };
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.parse::<toml::Table>().ok())
            .is_some_and(|table| {
                table.get("kind").and_then(toml::Value::as_str) == Some(settings::zones::SECONDARY)
            })
    }

    /// Whether the running generation `parent` holds zone `id` as the local root, by the `kind` of
    /// its `zone.toml` alone, read as [`ConfigManager::kind_in`] reads it. A file that does not
    /// read says no.
    fn local_root_in(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let Ok(Some(bytes)) = self.file_of(parent.revision, &meta) else {
            return false;
        };
        says_local_root(&bytes)
    }

    /// Whether the running revision holds zone `id` as a stub, by its `zone.toml` alone. `false`
    /// where no revision runs or its record does not read.
    pub(crate) fn runs_as_stub_now(&self, id: &zone::ZoneId) -> bool {
        let Ok(Some(revision)) = self.generations.current() else {
            return false;
        };
        let Ok(Some(record)) = self.recorded_generation(revision) else {
            return false;
        };
        self.kind_in(&record, id) == Running::Stub
    }

    pub(super) fn runs_as_stub(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        self.zone_files_in(parent, id)
            .is_ok_and(|held| self.reads_as_stub(&held, id))
    }

    /// Whether the generation `parent` holds zone `id` as a catalog zone, read with every check
    /// of its `zone.toml`.
    fn runs_as_catalog(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        let root = &self.roots.config.path;
        self.zone_files_in(parent, id).is_ok_and(|held| {
            settings::zones::parts_in_set(root, &held, id)
                .is_ok_and(|parts| settings::zones::reads_as_catalog(root, id, &parts))
        })
    }

    /// Whether the files `files` hold zone `id` as a stub zone, read with every check of a stub.
    pub(super) fn reads_as_stub(&self, files: &FileSet, id: &zone::ZoneId) -> bool {
        let root = &self.roots.config.path;
        settings::zones::parts_in_set(root, files, id)
            .is_ok_and(|parts| settings::zones::reads_as_stub(root, id, &parts))
    }

    /// Refuse the command that makes zone `new` where a frozen zone of the running generation
    /// `parent` has no directory in the configuration root: the new zone can be that zone moved
    /// and edited, which the watcher holds for the thaw (`Waiting`). A directory that cannot be
    /// looked at refuses it too. `leaves` is the zone that a convert leaves, which is not judged.
    fn check_no_vanished(
        &self,
        parent: &ConfigGeneration,
        new: &zone::ZoneId,
        leaves: Option<&zone::ZoneId>,
    ) -> Result<(), CommandError> {
        let root = &self.roots.config.path;
        let frozen = parent
            .manifest
            .iter()
            .filter(|entry| entry.path.ends_with(settings::zones::META))
            .filter_map(|entry| zone_of(&entry.path))
            .filter(|id| Some(id) != leaves);
        for id in frozen {
            let held = self.files_held(&id);
            // Before the replay of a process with a serial witness, a zone with a journal can still be
            // frozen.
            let waits = match &held {
                Held::Frozen(_) | Held::Doubted(_) | Held::Stopped(_) => true,
                Held::Unread(_) => self.holds_witness(),
                Held::Free => false,
            };
            if !waits {
                continue;
            }
            let there = super::zone_files::freeze::directory_there(root, &id).map_err(|error| {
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
                let gone = |which: &str, way_out: &str| {
                    format!(
                        "zone {new} is new while the directory of zone {id}, {which}, is gone from \
                         the configuration root, so it can be that zone moved. Move the directory \
                         back to zones/{id}/ first. {way_out}"
                    )
                };
                let uncertain = "whose freeze state is not certain";
                let problem = match &held {
                    Held::Frozen(_) | Held::Free => format!(
                        "zone {new} is new while the directory of frozen zone {id} is gone from \
                         the configuration root, so it can be that zone moved. Move the directory \
                         back to zones/{id}/ and thaw it first with tadoru zone thaw {id}"
                    ),
                    Held::Doubted(way_out) => gone(uncertain, way_out),
                    Held::Stopped(_) => gone(
                        "which is stopped and frozen",
                        &self.says_stopped_in_freeze(&id, "waits"),
                    ),
                    Held::Unread(why) => gone(
                        uncertain,
                        &format!(
                            "Nothing of it is taken before the replay of the start reads its journal \
                             ({why}): make the zone again once the start has replayed the journals"
                        ),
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
        if !super::zone_files::freeze::directory_there(root, id).map_err(unread)? {
            return Ok(true);
        }
        let Some(record) = crate::projected::Record::read(&self.roots.state.path).usable() else {
            return Ok(false);
        };
        // Through held directories, with no link followed and each file bounded, because this runs
        // under the lock of the applier: a pipe here held every command, a link read a file outside
        // the root, and a file of any size was read whole. The plan pass of the walk through held
        // directories found it.
        let inside = Path::new(crate::ZONES_DIR).join(id.as_str());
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
            .open(std::ffi::OsStr::new(crate::ZONES_DIR))
            .map_err(looked)?;
        let directory = zones
            .open(std::ffi::OsStr::new(id.as_str()))
            .map_err(looked)?;
        for name in directory.names().map_err(looked)? {
            let name = name.map_err(looked)?;
            let path = inside.join(&name);
            let Ok(bytes) = directory.read_file(&name, settings::max_bytes_of(&path)) else {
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
            .still_named(&top, std::ffi::OsStr::new(crate::ZONES_DIR))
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
    ///
    /// A stub of the running generation comes first: a rollback that drops it passes, and
    /// one that changes it, or turns it into a primary, is refused where a journal left a trace
    /// under its id. With no `parent`, a stub of the running directory with a trace refuses it.
    /// Where the `zone.toml` of the running generation does not read, the proofs of
    /// [`ConfigManager::kind_told`] say whether the zone is a stub.
    ///
    /// A zone that the rollback makes, which neither the record of `parent` nor its directory
    /// holds, is made over its journal as a command that makes a zone is: a journal that ends in a
    /// freeze passes, before the replay of a start too, and the replay of the generation publishes
    /// the zone frozen. Its directory is looked at through held directories, so any entry there,
    /// a link that points nowhere too, counts as a zone that runs. A doubt of its freeze state, and
    /// before the replay of a process that holds the serial witness a journal that does not end in
    /// a freeze, still refuse it.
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
            let generation = self.generations.directory(Revision::new(current));
            let running = generation.join(crate::ZONES_DIR);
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
            let zones_name = std::ffi::OsStr::new(crate::ZONES_DIR);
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
            // Zone by zone, from the `zone.toml` of the running directory, so a zone whose files
            // do not read hides no other. A stub with a trace refuses it, and so
            // does a zone whose `zone.toml` does not read, which can be one.
            for id in &ids {
                let kind = match kind_in_directory(&generation, id) {
                    None | Some(Running::Primary) => continue,
                    Some(kind) => kind,
                };
                if let Some(trace) = self.journal_trace(id) {
                    let trace = trace.words();
                    let (what, how) = match kind {
                        Running::Unread(why) => (
                            CAN_BE_A_STUB,
                            format!(
                                "its zone.toml of the running revision does not read ({why}), and \
                                 the record of that revision cannot be read, so nothing proves \
                                 that this rollback leaves it"
                            ),
                        ),
                        _ => (
                            A_STUB,
                            String::from(
                                "the record of the running revision cannot be read, so nothing \
                                 proves that this rollback leaves it",
                            ),
                        ),
                    };
                    return Err(refusal(self, id, &rolled_back_stub(id, what, &how, trace)));
                }
            }
            for id in ids {
                match self.files_held(&id) {
                    Held::Frozen(_) => return Err(frozen(self, &id, &blind(&id, "is frozen"))),
                    Held::Stopped(_) => {
                        let what = "takes no rollback, and the record of the running revision cannot \
                                    be read, so nothing proves that this one leaves its files";
                        return Err(refusal(self, &id, &self.says_stopped_in_freeze(&id, what)));
                    }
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
        let made: std::collections::BTreeSet<zone::ZoneId> = files
            .keys()
            .filter(|path| path.ends_with(settings::zones::META))
            .filter_map(|path| zone_of(path))
            .filter(|id| {
                let meta = Path::new(crate::ZONES_DIR)
                    .join(id.as_str())
                    .join(settings::zones::META);
                !parent.manifest.iter().any(|entry| entry.path == meta)
            })
            .collect();
        for new in &made {
            if !self.owned_or_absent(new)? {
                self.check_no_vanished(parent, new, None)?;
            }
        }
        let ids = changed_zones(parent, files);
        for id in ids {
            let kind = self.kind_in(parent, &id);
            let mut told = Told::Primary;
            let meta = Path::new(crate::ZONES_DIR)
                .join(id.as_str())
                .join(settings::zones::META);
            match &kind {
                // A stub of the running generation: a rollback that drops it passes and keeps its
                // journal, as its deletion does, and any other change of it meets the traces of a
                // journal first, so no freeze of a stub names a thaw, which takes no stub.
                Running::Stub => {
                    if !files.contains_key(&meta) {
                        continue;
                    }
                    if let Some(trace) = self.journal_trace(&id) {
                        let how = "this rollback changes it";
                        let trace = trace.words();
                        return Err(refusal(
                            self,
                            &id,
                            &rolled_back_stub(&id, A_STUB, how, trace),
                        ));
                    }
                }
                // A zone whose `zone.toml` of the running generation does not read can be a stub.
                // What else says its kind decides, and with a trace and no answer only its drop
                // passes, which keeps the journal of either kind. A freeze is still checked below
                // for a zone that nothing says is a stub.
                Running::Unread(why) => {
                    let dropped = !files.contains_key(&meta);
                    told = self.kind_told(parent, &id);
                    if dropped && told == Told::Stub {
                        continue;
                    }
                    if !dropped
                        && told != Told::Primary
                        && let Some(trace) = self.journal_trace(&id)
                    {
                        let problem = told.refused(
                            parent,
                            &id,
                            why,
                            trace.words(),
                            matches!(self.files_held(&id), Held::Frozen(_)),
                        );
                        return Err(refusal(self, &id, &problem));
                    }
                }
                Running::Primary => {}
            }
            // The rollback makes this zone where neither the record of the running revision nor
            // its directory holds it: the directory is looked at with no link followed, so a link
            // at the place of the zone, one that points nowhere too, is a zone that runs. A look
            // that fails counts as one too. A zone that the record names has its directory there,
            // so the look at the record is a second guard of the same fact, and it picks the words
            // of the refusal below.
            let unrecorded = made.contains(&id) && matches!(kind, Running::Primary);
            let makes = unrecorded && !self.in_running_directory(parent, &id);
            match self.files_held(&id) {
                // A zone that the rollback makes meets its journal as a command that makes a zone
                // does: the replay of the generation publishes it frozen. The next zone is checked
                // all the same.
                Held::Frozen(_) | Held::Stopped(_) if makes => {}
                Held::Stopped(_) if !files.contains_key(&meta) => {}
                Held::Stopped(_) => {
                    let what = "takes no rollback of its files";
                    return Err(refusal(self, &id, &self.says_stopped_in_freeze(&id, what)));
                }
                // No thaw takes a zone that the record does not hold, so the words name the entry
                // and the start, after which the freeze is read from what the replay published.
                Held::Frozen(_) if unrecorded => {
                    return Err(frozen(
                        self,
                        &id,
                        &format!(
                            "zone {id} is frozen by its journal, and zones/{id} of the directory \
                             of the running revision holds an entry that its record does not \
                             name, or cannot be looked at, so nothing says whether this rollback \
                             makes the zone or changes it. Start the server, which reads the \
                             journals, and roll back again"
                        ),
                    ));
                }
                Held::Frozen(_) => {
                    let problem = match &kind {
                        Running::Unread(why) => frozen_unread(parent, &id, why, &told),
                        Running::Primary | Running::Stub => format!(
                            "zone {id} is frozen, and this rollback changes its files: thaw it \
                             first with tadoru zone thaw {id}, then roll back"
                        ),
                    };
                    return Err(frozen(self, &id, &problem));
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

    /// Whether the directory of the running generation `parent` holds anything at the place of
    /// zone `id`, a link or a file too, looked at through held directories with no link followed.
    /// A look that fails says yes, so a zone that cannot be looked at counts as one that runs.
    fn in_running_directory(&self, parent: &ConfigGeneration, id: &zone::ZoneId) -> bool {
        let place = Path::new(crate::ZONES_DIR).join(id.as_str());
        crate::walk::there_below(&self.generations.directory(parent.revision), &place)
            .unwrap_or(true)
    }
}

impl crate::command::Locked<'_> {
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
    /// through, and any other edit of a stub's files is refused, because
    /// a stub does not read as a zone with records. A local root passes, with a trace of a journal
    /// under its id too, because no journal is ever replayed onto it. With no parent, nothing runs, and nothing is
    /// refused.
    pub(super) fn check_hand_edit(
        &self,
        payload: &Payload,
        parent: Option<&ConfigGeneration>,
        files: &FileSet,
    ) -> Result<(), CommandError> {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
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
            // Its new files meet every check of a revision all the same.
            if settings_alone(payload, &id) && self.runs_as_stub(parent, &id) {
                continue;
            }
            // A catalog zone keeps no journal and no file of records: the server builds them. So an
            // edit of it repeats or undoes nothing that a journal holds, and its new files meet
            // every check of a revision all the same. A journal of a primary under its id is
            // another matter: an edit that keeps the zone is refused, as for a stub, and its
            // deletion passes.
            if self.runs_as_catalog(parent, &id) {
                let meta = Path::new(crate::ZONES_DIR)
                    .join(id.as_str())
                    .join(settings::zones::META);
                match self.journal_trace(&id) {
                    Some(trace) if files.contains_key(&meta) => {
                        let words = super::secondaries::catalog_with_journal(&id, &trace);
                        return Err(refusal(self, &id, &words));
                    }
                    _ => continue,
                }
            }
            // A local root keeps no journal and no file of records: its copy comes from its sources.
            // No journal is ever replayed onto it, so an edit that keeps it a local root, or that
            // deletes it, repeats or undoes nothing, also where a journal left a trace under its
            // id. A change to another kind makes a zone that can replay a journal, so it is refused
            // where a trace stands under the id. Its new files meet every check of a revision all
            // the same.
            if self.local_root_in(parent, &id) {
                if !keeps_local_root(files, &id)
                    && let Some(trace) = self.journal_trace(&id)
                {
                    return Err(refusal(self, &id, &local_root_with_journal(&id, &trace)));
                }
                continue;
            }
            // The zone that a convert leaves, where the running revision runs it as a stub, by its
            // `zone.toml` alone: the reader of a zone with records refuses a stub, so it would
            // refuse every convert out of a stub at its id. The new files meet every check of a
            // revision all the same.
            let converted = match payload {
                Payload::ConvertZone(convert) if convert.zone == id => {
                    if self.kind_in(parent, &id) == Running::Stub {
                        continue;
                    }
                    true
                }
                _ => false,
            };
            self.check_zone_edit(&id, records, parent, files, converted)?;
        }
        Ok(())
    }
}

impl crate::command::Locked<'_> {
    /// [`ConfigManager::check_hand_edit`] of zone `id`, where `records` says whether the payload
    /// holds a `*.zone` file of it. `converted` says that a convert leaves the zone: it passes a
    /// zone that takes updates and one whose journal holds changes past its files, because such a
    /// journal is a trace, which the convert meets under its own look before these checks.
    fn check_zone_edit(
        &self,
        id: &zone::ZoneId,
        records: bool,
        parent: &ConfigGeneration,
        files: &FileSet,
        converted: bool,
    ) -> Result<(), CommandError> {
        let meta = Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        if !parent.manifest.iter().any(|entry| entry.path == meta) {
            return Ok(());
        }
        let stays = files.contains_key(&meta);
        if !stays {
            return Ok(());
        }
        let root = &self.roots.config.path;
        let read = |set: &FileSet| {
            settings::zones::parts_in_set(root, set, id)
                .and_then(|parts| settings::zones::one(root, id, &parts))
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
        // A convert that keeps the id of the zone met no trace of a journal there, so nothing of a
        // journal can be repeated or undone, whatever stopped the zone.
        if converted {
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
        let stopped = self.zone_book().stop_reason(id);
        // A secondary keeps no journal, and each journal command refuses it, so a secondary stopped
        // over a journal under its id is given the way out of its id: the words alone differ.
        if let Some(reason) = &stopped
            && matches!(
                self.journalless(id),
                Ok(Some(super::secondaries::Journalless::Secondary))
            )
        {
            let problem = format!(
                "zone {id} is stopped ({reason}), so it takes no hand edit. A secondary zone keeps \
                 no journal, so no journal command brings this one back. Delete the zone first, \
                 then make the secondary under another id, or make a primary at this id"
            );
            return Err(refusal(self, id, &problem));
        }
        if let Some(reason) = stopped {
            // A journal that ends in a freeze takes no remake, and a stopped zone takes no thaw,
            // but a cut back to the freeze keeps it, so the next start finds the zone frozen. The
            // message names the cut only where the cut works.
            let problem = match self.freeze_cut(id) {
                cut @ (FreezeCut::Keeps | FreezeCut::Refused(_)) => {
                    stopped_in_freeze(id, &reason, &cut, "takes no hand edit")
                }
                // The stop of the start for the place gives its words already.
                FreezeCut::Unread(place) if reason.contains(place.as_str()) => {
                    format!("zone {id} is stopped ({reason}), so it takes no hand edit")
                }
                FreezeCut::Unread(place) => format!(
                    "zone {id} is stopped ({reason}), so it takes no hand edit, and its journal is \
                     not read: {place}"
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
        if let Changes::Place(place) = &journal {
            return Err(refusal(
                self,
                id,
                &format!(
                    "zone {id} takes no hand edit: its journal is not read, so nothing says \
                     whether it holds changes that its files lack: {place}"
                ),
            ));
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
            return Err(own_refusal(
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
            Changes::None | Changes::Unbound | Changes::Unread(_) | Changes::Place(_) => Ok(()),
            Changes::Past => Err(own_refusal(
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
}

impl ConfigManager {
    /// The words of a refusal of zone `id` for [`Held::Stopped`]: `what` it takes not.
    pub(super) fn says_stopped_in_freeze(&self, id: &zone::ZoneId, what: &str) -> String {
        let published = self.live.as_ref().map(|live| live.snapshot());
        let zones = published.as_ref().map(|published| published.zones.iter());
        let zone = zones.and_then(|mut zones| zones.find(|zone| zone.id() == id));
        let reason = zone.and_then(zone::Zone::explicit_stop);
        stopped_in_freeze(
            id,
            reason.unwrap_or("see its state"),
            &self.freeze_cut(id),
            what,
        )
    }

    /// What a cut does for the freeze in which the whole frames of the journal of zone `id` end. It
    /// keeps the freeze where every check of the cut passes ([`ConfigManager::cut_of`]) and its
    /// default point is that freeze. The server can run here, so the zone is read with no write
    /// ([`ConfigManager::read_journal_command`], [`ReadFor::Generation`]). The cut, run later with
    /// the server stopped, reads it again.
    fn freeze_cut(&self, id: &zone::ZoneId) -> FreezeCut {
        // Through held directories, so a named pipe at the place is said at once.
        let bytes = match zone_store::journal::held::read(&self.roots.state.path, id) {
            Ok(bytes) => bytes,
            Err(unread) => return FreezeCut::Unread(place_words(&unread)),
        };
        let Ok(Some(frozen)) = self.standing_freeze(id, bytes.as_deref()) else {
            return FreezeCut::NoFreeze;
        };
        let cut = self
            .read_journal_command(id, Work::Cut)
            .map_err(|refused| refused.to_string())
            .and_then(|read| self.cut_at_freeze(id, &read, frozen.sequence));
        match cut {
            Ok(()) => FreezeCut::Keeps,
            Err(why) => FreezeCut::Refused(why),
        }
    }

    /// Whether the journal of zone `id` holds a change transaction past the point that its files
    /// hold under the running generation `parent` ([`ConfigManager::changes_in`]). A missing
    /// journal holds none. A zone that `listed` says the parent lists in `unmarked` is
    /// [`Changes::Unbound`] where the ledger gives it no anchor, and is read as any
    /// other zone where a remake or a cut anchored it.
    fn journal_changes(
        &self,
        id: &zone::ZoneId,
        parent: &ConfigGeneration,
        listed: bool,
    ) -> Result<Changes, CommandError> {
        // Through held directories, so a named pipe at the place refuses the edit at once, in the
        // words of the place, whatever the ledger says of the zone.
        let reading = match zone_store::journal::held::read(&self.roots.state.path, id) {
            // A failure of the file system, such as a permission, says that the journal does not
            // read, as any reading that fails says it.
            Err(unread @ zone_store::journal::held::Unread::Io { .. }) => {
                Some(Err(unread.to_string()))
            }
            Err(unread) => return Ok(Changes::Place(place_words(&unread))),
            Ok(None) => None,
            Ok(Some(bytes)) => match zone::journal::outline(&bytes) {
                Ok(reading)
                    if reading.header.zone == *id && reading.end == zone::journal::End::Whole =>
                {
                    Some(Ok(reading))
                }
                Ok(_) => Some(Err(
                    "it belongs to another zone or does not end whole".to_string()
                )),
                Err(why) => Some(Err(why.to_string())),
            },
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
    /// The journal stands at a place that is not read, such as a named pipe or a link, in these
    /// words with their way out, so nothing says.
    Place(String),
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
    /// The journal ends in a freeze, and the cut at it refuses in these words, with their way out.
    Refused(String),
    /// The journal stands at a place that is not read, in these words with their way out, so
    /// nothing says whether it ends in a freeze.
    Unread(String),
}

/// The words of a journal at a place that is not read, such as a named pipe, a socket or a link,
/// and its way out. Such a place is never read through or waited on.
fn place_words(unread: &zone_store::journal::held::Unread) -> String {
    format!("{unread}. {}", unread.way_out())
}

/// Every path that `payload` edits as a person does: writes, deletes, sets or unsets, the members of a
/// batch included. A thaw, a checkpoint and a rollback are no edit of this kind: the thaw and the
/// checkpoint carry the files that the server made for the zone, and a rollback puts back the
/// files of a revision that ran.
fn edited_paths(payload: &Payload, out: &mut Vec<PathBuf>) {
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    out.extend(changes.into_iter().map(|(path, _)| path));
}

/// Each zone with a file that differs between the generation `parent` and the set `files`.
fn changed_zones(parent: &ConfigGeneration, files: &FileSet) -> Vec<zone::ZoneId> {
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
    ids
}

/// The zone whose directory holds `path`, `zones/<id>/<file>`, or `None` for any other path.
/// Each of the three parts is a name: `zones/<id>/..` names no file of a zone, so it reads no
/// journal, and the check of the files refuses the path.
pub(super) fn zone_of(path: &Path) -> Option<zone::ZoneId> {
    use std::path::Component::Normal;
    let mut parts = path.components();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Normal(first)), Some(Normal(id)), Some(Normal(_)), None)
            if first == crate::ZONES_DIR =>
        {
            zone::ZoneId::new(id.to_str()?).ok()
        }
        _ => None,
    }
}

/// The refusal of a hand edit of zone `id`, naming its directory in the configuration root.
pub(super) fn refusal(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(refused(manager, id, problem))
}

/// [`refusal`], in words that name zone `id` alone, so whoever can view the zone can read them.
fn own_refusal(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Invalid(refused(manager, id, problem).from_its_file())
}

/// The words of a refusal of zone `id`, whose edit by hand waits for the clock.
fn waits_for_the_clock(id: &zone::ZoneId) -> String {
    format!(
        "zone {id} takes no change of its files: an edit by hand of them waits for the clock of the \
         server. Correct the clock and wait until the server took the edit, or put the files in the \
         configuration root back as they were. Then make this change again"
    )
}

/// The words of a refusal of zone `id`, whose freeze state is in doubt: `what` it
/// takes not, then the way out of its stop, `way_out`.
pub(super) fn doubted(id: &zone::ZoneId, what: &str, way_out: &str) -> String {
    format!("zone {id} {what} while its freeze state is not certain: {way_out}")
}

/// The words of a refusal of zone `id`, which is stopped for `reason` and was frozen before:
/// `what` it takes not, then what `cut` says of the way back to the freeze.
fn stopped_in_freeze(id: &zone::ZoneId, reason: &str, cut: &FreezeCut, what: &str) -> String {
    let stands = format!("zone {id} is stopped ({reason}) and it was frozen before, so it {what}");
    match cut {
        FreezeCut::Keeps => format!(
            "{stands}. With the server stopped, cut the journal back to the freeze with tadoru zone \
             journal cut {}: the next start finds the zone frozen, and its thaw takes the edit",
            super::witness::zone_argument(id)
        ),
        FreezeCut::Refused(why) => format!(
            "{stands}. A remake would drop that freeze, and the cut back to it refuses: {why}"
        ),
        FreezeCut::Unread(_) | FreezeCut::NoFreeze => stands,
    }
}

/// The words of a refusal of zone `id` before the replay of a process that holds the serial witness
/// has read its journal: `what` it takes not, and `why` it waits.
pub(super) fn unreplayed(id: &zone::ZoneId, what: &str, why: &str) -> String {
    format!(
        "zone {id} {what} before the replay of the start reads its journal ({why}). Try again once \
         the start has replayed the journals"
    )
}

/// What [`rolled_back_stub`] calls a zone that is a stub.
pub(super) const A_STUB: &str = "this stub";

/// What [`rolled_back_stub`] calls a zone that nothing says is a stub or is none.
const CAN_BE_A_STUB: &str = "this zone can be a stub, and it";

/// The words of the refusal of a rollback over the stub `id`, which holds `trace` of a journal of a
/// primary zone, where `what` is [`A_STUB`] or [`CAN_BE_A_STUB`] and `how` says what the rollback
/// does to it. The way out is its deletion, after which the rollback makes the zone again.
pub(super) fn rolled_back_stub(id: &zone::ZoneId, what: &str, how: &str, trace: &str) -> String {
    format!(
        "zone {id}: {what} holds the journal of a primary zone, and {how} (found: {trace}). \
         Delete the stub first, with tadoru zone delete {id} while the server runs, or with the \
         server stopped by a rollback to a revision that does not hold it, then roll back: the \
         rollback then makes the zone again. {}",
        made_again()
    )
}

/// What a zone is in a running revision, read from its `zone.toml` alone, so a stub whose other
/// files do not read is still a stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Running {
    Primary,
    Stub,
    /// The `zone.toml` does not read, for this reason, so the zone can be either.
    Unread(String),
}

/// Whether the `zone.toml` with the bytes `meta` says `kind = "local_root"`. A file that does not
/// read says no.
fn says_local_root(meta: &[u8]) -> bool {
    std::str::from_utf8(meta)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
        .is_some_and(|table| {
            table.get("kind").and_then(toml::Value::as_str) == Some(settings::zones::LOCAL_ROOT)
        })
}

/// Whether the file set `files` keeps zone `id` a local root or deletes it: its `zone.toml` is not
/// there, or says `kind = "local_root"`.
fn keeps_local_root(files: &FileSet, id: &zone::ZoneId) -> bool {
    let meta = Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META);
    files
        .get(&meta)
        .is_none_or(|(bytes, _)| says_local_root(bytes))
}

/// The words of the refusal of an edit that turns the local root `id` into another kind while
/// `trace`, a trace of a journal, stands under its id.
fn local_root_with_journal(id: &zone::ZoneId, trace: &super::stub_trace::Trace) -> String {
    format!(
        "zone {id} is the local root, and its id holds the journal of a primary zone ({}). Another \
         kind at this id could replay that journal. Delete the local root, and make the zone \
         under another id",
        trace.words()
    )
}

/// What the `zone.toml` with the bytes `meta` makes its zone: a stub where it says
/// `kind = "stub"`, a primary where it reads and says another kind or none.
pub(super) fn kind_of_meta(meta: &[u8]) -> Running {
    let table = match std::str::from_utf8(meta)
        .map_err(|error| error.to_string())
        .and_then(|text| {
            text.parse::<toml::Table>()
                .map_err(|error| error.to_string())
        }) {
        Ok(table) => table,
        Err(why) => return Running::Unread(why),
    };
    match table.get("kind") {
        None => Running::Primary,
        Some(toml::Value::String(kind)) if kind == "stub" => Running::Stub,
        Some(toml::Value::String(_)) => Running::Primary,
        Some(_) => Running::Unread(String::from("its kind is not a text")),
    }
}

/// What zone `id` is in the generation directory `generation`, from its `zone.toml` read through
/// held directories with its bound, or `None` where the directory holds no directory of it. A
/// directory of the zone with no `zone.toml` in it is `Unread`: its zone can be a stub whose
/// `zone.toml` is gone.
pub(super) fn kind_in_directory(generation: &Path, id: &zone::ZoneId) -> Option<Running> {
    let meta = Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META);
    let unread =
        |refused: crate::walk::Refused| Running::Unread(refused.into_config("zones").to_string());
    let held = crate::walk::Directory::root(generation)
        .and_then(|top| top.open(std::ffi::OsStr::new(crate::ZONES_DIR)))
        .and_then(|zones| zones.open(std::ffi::OsStr::new(id.as_str())));
    let zone = match held {
        Ok(zone) => zone,
        Err(crate::walk::Refused::Missing(_)) => return None,
        Err(refused) => return Some(unread(refused)),
    };
    Some(
        match zone.read_file(
            std::ffi::OsStr::new(settings::zones::META),
            settings::max_bytes_of(&meta),
        ) {
            Ok(bytes) => kind_of_meta(&bytes),
            Err(crate::walk::Refused::Missing(_)) => {
                Running::Unread(String::from("its directory holds no zone.toml"))
            }
            Err(refused) => unread(refused),
        },
    )
}

/// Whether every change of `payload` to a file of zone `id` is a `Set` or an `Unset` of its
/// `zone.toml`, as the routes of settings make it, with one change at least.
fn settings_alone(payload: &Payload, id: &zone::ZoneId) -> bool {
    let meta = Path::new(crate::ZONES_DIR)
        .join(id.as_str())
        .join(settings::zones::META);
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    let mut seen = false;
    for (path, edit) in changes {
        if zone_of(&path).as_ref() != Some(id) {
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
    /// A `ReplaceFile`, a `CreateFile`, a `ReplaceBytes` or a `CreateBytes`.
    Whole,
    /// A `DeleteFile`.
    Delete,
}

/// Each path that `payload` changes, in its order, and how. A convert changes the files of both
/// directories: it deletes each file of the old directory that the new zone does not write, and
/// writes each file of the new zone whole.
fn edits_of(payload: &Payload, out: &mut Vec<(PathBuf, Edit)>) {
    match payload {
        Payload::Set { path, .. } | Payload::Unset { path, .. } => {
            out.push((path.clone(), Edit::Setting));
        }
        Payload::ReplaceFile { path, .. }
        | Payload::CreateFile { path, .. }
        | Payload::ReplaceBytes { path, .. }
        | Payload::CreateBytes { path, .. } => {
            out.push((path.clone(), Edit::Whole));
        }
        Payload::DeleteFile { path } => out.push((path.clone(), Edit::Delete)),
        Payload::ConvertZone(convert) => {
            out.extend(
                convert
                    .deleted()
                    .into_iter()
                    .map(|path| (path, Edit::Delete)),
            );
            out.extend(
                convert
                    .written()
                    .into_iter()
                    .map(|path| (path, Edit::Whole)),
            );
        }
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
        | Payload::SerialMove { .. }
        | Payload::RecordExpiry { .. } => {}
        // The sync of a catalog zone is the server's, and the applier lowers it into a batch of
        // its files under its lock, which this then reads as any batch.
        Payload::CatalogSync { .. } => {}
    }
}

/// Whether `payload` deletes the file at `path` and does not make it again after.
fn deleted_whole(payload: &Payload, path: &Path) -> bool {
    let mut changes = Vec::new();
    edits_of(payload, &mut changes);
    changes
        .iter()
        .rev()
        .find(|(changed, _)| changed == path)
        .is_some_and(|(_, edit)| *edit == Edit::Delete)
}

/// The refusal of a change of the files of zone `id`, which is frozen: [`CommandError::Frozen`].
pub(super) fn frozen(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> CommandError {
    CommandError::Frozen(refused(manager, id, problem))
}

/// What a refusal of zone `id` says, naming its directory in the configuration root.
fn refused(manager: &ConfigManager, id: &zone::ZoneId, problem: &str) -> ConfigError {
    ConfigError::invalid(
        &manager
            .roots
            .config
            .path
            .join(crate::ZONES_DIR)
            .join(id.as_str()),
        "zones",
        problem.to_string(),
    )
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod held_tests {
    use super::super::tests::manager;
    use tadoru_core::Revision;
    use tadoru_core::UnixSeconds;

    /// A pipe in the directory of a zone does not hold the look at whether a person moved a zone
    /// there: it is no file this server wrote, so the answer is no, at once. The read by path
    /// waited on the pipe for a writer, holding the lock of the applier.
    #[test]
    fn a_pipe_in_a_zone_directory_does_not_hold_the_look_at_it() {
        let (dir, manager) = manager();
        assert_eq!(
            manager.adopt(UnixSeconds::new(100)).unwrap(),
            Some(Revision::new(1))
        );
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
        assert_eq!(
            manager.adopt(UnixSeconds::new(100)).unwrap(),
            Some(Revision::new(1))
        );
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
                UnixSeconds::new(200),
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
        manager
            .check_rollback(None, current.value(), &none)
            .unwrap();

        let zones = manager.generations.directory(current).join("zones");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        std::fs::rename(&zones, dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&empty, &zones).unwrap();
        let error = manager
            .check_rollback(None, current.value(), &none)
            .expect_err("a link hid the zones")
            .to_string();
        assert!(error.contains("symbolic link"), "{error}");
    }
}
