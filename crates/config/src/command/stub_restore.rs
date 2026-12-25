//! A restore over a stub zone of the running revision. An archive carries no journal, so a journal
//! under the id of a stub stays over a restore, and a restore that changes such a stub, or turns it
//! into a primary over that journal, is refused before its mark, as `PATCH` is. A restore that
//! drops the stub, or leaves it byte for byte, goes on.

use std::path::Path;

use super::CommandError;
use crate::command::StoppedHandle;
use crate::generation::FileSet;
use settings::error::ConfigError;

/// What a restore does to a stub zone of the running revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubAtRestore {
    /// The restored revision holds no such zone. The journal stays, as for a deletion.
    Dropped,
    /// The restored revision holds the stub byte for byte.
    Equal,
    /// The restored revision changes the stub, or turns it into a primary zone where `primary`
    /// says so, and `trace` of a journal of a primary stands under its id: the restore is refused.
    Changed { trace: String, primary: bool },
}

impl StubAtRestore {
    /// The zones that the generation in the directory `directory` holds as stub zones, read as
    /// [`StubAtRestore::unjudged`] reads a revision: from the zones of the directory, each through
    /// held directories with no link followed, and from a `zone.toml` that is a regular file within
    /// its bound and says `kind = "stub"`. A restore reads it in the generation that it stages, to
    /// say that a journal here stays under a zone that the restored revision holds as a stub. A
    /// zone whose `zone.toml` does not read is not in it, nor is any zone where the directory of
    /// the generation or of its zones does not read: the check of the staged files refuses such a
    /// generation before a restore goes on.
    pub fn stubs_in(directory: &Path) -> std::collections::BTreeSet<zone::ZoneId> {
        use super::hand_edit::{Running, kind_in_directory};
        zones_in(directory)
            .unwrap_or_default()
            .into_iter()
            .filter(|id| matches!(kind_in_directory(directory, id), Some(Running::Stub)))
            .collect()
    }
}

/// A zone of the running revision that is a stub zone, or can be one, over a journal file of its
/// id in the state root ([`StubAtRestore::unjudged`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnjudgedStub {
    pub zone: zone::ZoneId,
    /// Why its `zone.toml` does not read, where it can be a stub; `None` for a stub.
    pub unread: Option<String>,
    /// Why the place of its journal file cannot be looked at; `None` where a file stands there.
    pub journal: Option<String>,
}

impl StubAtRestore {
    /// What the dry run of a restore can say of the stub zones of the running revision of the state
    /// root `state_root` where it holds no copy of the ledger to judge them over. It opens no
    /// database, and reads the revision as [`StoppedHandle::stubs_at_restore`] reads one whose
    /// record it cannot read: from the zones of its directory, each through held directories with
    /// no link followed, and from a `zone.toml` that is a regular file within its bound.
    ///
    /// `None` where the revision can hold no stub zone: no revision runs, its directory
    /// holds no `zones`, or each zone reads as a primary. Else each zone that is a stub, or
    /// can be one because its `zone.toml` does not read, and that has a journal file in the
    /// state root: an entry of any kind at `zones/<id>/updates.jnl`, looked at through held
    /// directories with a look that opens nothing ([`crate::walk::there_below`]). A place
    /// that cannot be looked at counts, with the reason. An error where the directory of
    /// the revision or of its zones does not read, where any zone can be a stub.
    ///
    /// It reads the directory alone. Where the ledger reads, the check of the run takes the zones
    /// of the record of the revision instead, with the digest of each file, and each trace of a
    /// journal that the ledger holds. So a zone that the record holds and the directory lost, a
    /// `zone.toml` of a stub that was written over to read as another kind, and a stub whose trace
    /// only the ledger holds are named there and not here. Without a database, nothing here can
    /// know them.
    pub fn unjudged(state_root: &Path) -> Option<Result<Vec<UnjudgedStub>, String>> {
        use super::hand_edit::{Running, kind_in_directory};
        let generations = crate::generation::Generations::new(state_root);
        let revision = match generations.current() {
            Ok(Some(revision)) => revision,
            Ok(None) => return None,
            Err(error) => return Some(Err(error.to_string())),
        };
        let directory = generations.directory(revision);
        let ids = match zones_in(&directory) {
            Ok(ids) => ids,
            Err(error) => return Some(Err(error.to_string())),
        };
        let mut possible = false;
        let mut stubs = Vec::new();
        for id in ids {
            let unread = match kind_in_directory(&directory, &id) {
                None | Some(Running::Primary) => continue,
                Some(Running::Stub) => None,
                Some(Running::Unread(why)) => Some(why),
            };
            possible = true;
            let place = Path::new(crate::ZONES_DIR)
                .join(id.as_str())
                .join(zone_store::journal::FILE);
            let journal = match crate::walk::there_below(state_root, &place) {
                Ok(false) => continue,
                Ok(true) => None,
                Err(refused) => Some(look_refused(refused)),
            };
            stubs.push(UnjudgedStub {
                zone: id,
                unread,
                journal,
            });
        }
        possible.then_some(Ok(stubs))
    }
}

/// Why the look at the place of a journal file did not answer, in the words of that look, which
/// follows no link and opens no file.
fn look_refused(refused: crate::walk::Refused) -> String {
    use crate::walk::Refused;
    match refused {
        Refused::Link(path) => format!(
            "{} is a symbolic link, which this look does not follow",
            path.display()
        ),
        Refused::NotDirectory(path) => format!("{} is not a directory", path.display()),
        Refused::Io(path, error) => format!("{} cannot be looked at: {error}", path.display()),
        Refused::Missing(path)
        | Refused::NotRegular(path)
        | Refused::TooLarge { path, .. }
        | Refused::Changed(path)
        | Refused::Unkept { path, .. }
        | Refused::NotInside(path) => format!("{} cannot be looked at", path.display()),
    }
}

impl StoppedHandle<'_> {
    /// Each stub zone of the running revision that the restore of the generation in the directory
    /// `restored` drops, leaves as it is, or changes while a trace of a journal stands under its id
    /// ([`crate::ConfigManager::journal_trace`]). A stub with no trace that the restore changes is left
    /// out: nothing holds it. The kind of a zone is read from its `zone.toml` alone, so a stub
    /// whose other files do not read is still one, and a zone whose `zone.toml` does not read
    /// counts as one. Where the record of the running revision does not read, the zones of its
    /// directory are read one at a time. An error says that nothing judged the stubs, which a first
    /// run of a restore refuses. Nothing where no revision runs.
    pub fn stubs_at_restore(
        self,
        restored: &Path,
    ) -> Result<Vec<(zone::ZoneId, StubAtRestore)>, CommandError> {
        use super::hand_edit::Running;
        let Some(revision) = self
            .manager
            .generations
            .current()
            .map_err(CommandError::Invalid)?
        else {
            return Ok(Vec::new());
        };
        let record = self.manager.recorded_generation(revision).ok().flatten();
        let directory = self.manager.generations.directory(revision);
        let ids: std::collections::BTreeSet<zone::ZoneId> = match &record {
            Some(record) => record
                .manifest
                .iter()
                .filter(|entry| entry.path.ends_with(settings::zones::META))
                .filter_map(|entry| super::hand_edit::zone_of(&entry.path))
                .collect(),
            None => zones_in(&directory).map_err(CommandError::Invalid)?,
        };
        let mut stubs = Vec::new();
        let mut after: Option<FileSet> = None;
        for id in ids {
            let kind = match &record {
                Some(record) => self.manager.kind_in(record, &id),
                None => match super::hand_edit::kind_in_directory(&directory, &id) {
                    Some(kind) => kind,
                    None => continue,
                },
            };
            if kind == Running::Primary {
                continue;
            }
            let after = match &mut after {
                Some(after) => after,
                None => after.insert(super::read_set(restored).map_err(CommandError::Invalid)?),
            };
            // The files that run, where they read as the record holds them: a zone whose files do
            // not read is never equal to what the restore puts back.
            let running = record
                .as_ref()
                .and_then(|record| self.manager.zone_files_in(record, &id).ok())
                .map(|files| of_zone(&files, &id));
            let there = of_zone(after, &id);
            let meta = Path::new(crate::ZONES_DIR)
                .join(id.as_str())
                .join(settings::zones::META);
            let at = if !there.contains_key(&meta) {
                StubAtRestore::Dropped
            } else if running.as_ref() == Some(&there) {
                StubAtRestore::Equal
            } else {
                match self.manager.journal_trace(&id) {
                    Some(trace) => StubAtRestore::Changed {
                        trace: match kind {
                            Running::Unread(why) => format!(
                                "{}, and its zone.toml of the running revision does not read \
                                 ({why}), so it can be a stub",
                                trace.words()
                            ),
                            _ => trace.words().to_string(),
                        },
                        primary: !self.manager.reads_as_stub(after, &id),
                    },
                    None => continue,
                }
            };
            stubs.push((id, at));
        }
        Ok(stubs)
    }
}

/// The zones of the generation directory `directory`, by the names of its directory of zones, read
/// through held directories.
fn zones_in(directory: &Path) -> Result<std::collections::BTreeSet<zone::ZoneId>, ConfigError> {
    let listed = |refused: crate::walk::Refused| refused.into_config("zones");
    let top = crate::walk::Directory::root(directory).map_err(listed)?;
    let zones = match top.open(std::ffi::OsStr::new(crate::ZONES_DIR)) {
        Ok(zones) => zones,
        Err(crate::walk::Refused::Missing(_)) => return Ok(Default::default()),
        Err(refused) => return Err(listed(refused)),
    };
    let mut ids = std::collections::BTreeSet::new();
    for name in zones.names().map_err(listed)? {
        if let Some(id) = name
            .map_err(listed)?
            .to_str()
            .and_then(|name| zone::ZoneId::new(name).ok())
        {
            ids.insert(id);
        }
    }
    Ok(ids)
}

/// The bytes of each file of zone `id` in `files`, by path.
fn of_zone(
    files: &FileSet,
    id: &zone::ZoneId,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    files
        .iter()
        .filter(|(path, _)| super::hand_edit::zone_of(path).as_ref() == Some(id))
        .map(|(path, (bytes, _))| (path.clone(), bytes.clone()))
        .collect()
}
