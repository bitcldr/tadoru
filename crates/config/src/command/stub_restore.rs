//! A restore over a stub zone of the running revision. An archive carries no journal, so a journal
//! under the id of a stub stays over a restore, and a restore that changes such a stub, or turns it
//! into a primary over that journal, is refused before its mark, as `PATCH` is. A restore that
//! drops the stub, or leaves it byte for byte, goes on.

use std::path::Path;

use super::CommandError;
use crate::command::StoppedHandle;
use crate::error::ConfigError;
use crate::generation::FileSet;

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
    /// Whether the running revision of the state root `state_root` can hold a stub zone, read as
    /// [`StoppedHandle::stubs_at_restore`] reads a revision whose record it cannot read: from the
    /// zones of its directory, each through held directories with no link followed, and from a
    /// `zone.toml` that is a regular file within its bound. A zone whose `zone.toml` does not read
    /// can be a stub, and so can each zone where the directory of the revision or of its zones does
    /// not read. It opens no database, so the dry run of a restore asks it where it holds no copy of
    /// the ledger to judge the stubs over. `false` where no revision runs, or its directory holds
    /// no `zones`.
    ///
    /// It reads the directory alone. Where the ledger reads, the check takes the zones of the record
    /// of the revision instead, with the digest of each file. So a zone that the record holds and
    /// the directory lost, or a `zone.toml` of a stub that was written over to read as another kind,
    /// is no stub here and one there. Without a database, nothing here can know it.
    pub fn possible(state_root: &Path) -> bool {
        use super::hand_edit::{Running, kind_in_directory};
        let generations = crate::generation::Generations::new(state_root);
        let revision = match generations.current() {
            Ok(Some(revision)) => revision,
            Ok(None) => return false,
            Err(_) => return true,
        };
        let directory = generations.directory(revision);
        let Ok(ids) = zones_in(&directory) else {
            return true;
        };
        ids.iter().any(|id| {
            !matches!(
                kind_in_directory(&directory, id),
                None | Some(Running::Primary)
            )
        })
    }
}

impl StubAtRestore {
    /// The zones that the generation in the directory `directory` holds as stub zones, read as
    /// [`StubAtRestore::possible`] reads a revision: from the zones of the directory, each through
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
    /// Each zone of the running revision of the state root `state_root` that is a stub zone, or can
    /// be one, read from its directory as [`StubAtRestore::possible`] reads it, and that has a
    /// journal file in the state root: an entry of any kind at its place, `zones/<id>/updates.jnl`,
    /// looked at through held directories with no link followed. A place that cannot be looked at,
    /// such as a link where a directory of it belongs, counts, with the reason. The dry run of a
    /// restore names these where it holds no copy of the ledger to judge the stubs over, and opens
    /// no database. A trace of a journal that only the ledger holds, which the run with `--yes`
    /// also reads, is not here. Nothing where no revision runs; an error where the directory of the
    /// revision or of its zones does not read.
    pub fn unjudged(state_root: &Path) -> Result<Vec<UnjudgedStub>, String> {
        use super::hand_edit::{Running, kind_in_directory};
        let generations = crate::generation::Generations::new(state_root);
        let revision = match generations.current() {
            Ok(Some(revision)) => revision,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.to_string()),
        };
        let directory = generations.directory(revision);
        let ids = zones_in(&directory).map_err(|error| error.to_string())?;
        let mut stubs = Vec::new();
        for id in ids {
            let unread = match kind_in_directory(&directory, &id) {
                None | Some(Running::Primary) => continue,
                Some(Running::Stub) => None,
                Some(Running::Unread(why)) => Some(why),
            };
            let journal = match journal_file(state_root, &id) {
                JournalFile::Absent => continue,
                JournalFile::There => None,
                JournalFile::Unknown(why) => Some(why),
            };
            stubs.push(UnjudgedStub {
                zone: id,
                unread,
                journal,
            });
        }
        Ok(stubs)
    }
}

/// What stands at the place of the journal file of a zone in the state root.
enum JournalFile {
    Absent,
    There,
    /// The place cannot be looked at, for this reason.
    Unknown(String),
}

/// The look at `zones/<id>/updates.jnl` of the state root `state_root`: the directories through
/// held opens with no link followed, and the entry by a look that does not follow it, so a link, a
/// pipe or a directory there counts as a file and nothing blocks.
fn journal_file(state_root: &Path, id: &zone::ZoneId) -> JournalFile {
    use crate::walk::{Directory, Refused};
    let unknown = |refused: Refused| JournalFile::Unknown(refused.into_config("zones").to_string());
    let zone = Directory::root(state_root)
        .and_then(|root| root.open(std::ffi::OsStr::new(crate::zones::DIR)))
        .and_then(|zones| zones.open(std::ffi::OsStr::new(id.as_str())));
    let zone = match zone {
        Ok(zone) => zone,
        Err(Refused::Missing(_)) => return JournalFile::Absent,
        Err(refused) => return unknown(refused),
    };
    match zone.kind(std::ffi::OsStr::new(zone_store::journal::FILE)) {
        Ok(_) => JournalFile::There,
        Err(Refused::Missing(_)) => JournalFile::Absent,
        Err(refused) => unknown(refused),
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
                .filter(|entry| entry.path.ends_with(crate::zones::META))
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
            let meta = Path::new(crate::zones::DIR)
                .join(id.as_str())
                .join(crate::zones::META);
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
    let zones = match top.open(std::ffi::OsStr::new(crate::zones::DIR)) {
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
