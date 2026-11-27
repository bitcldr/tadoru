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
