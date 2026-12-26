//! What a freeze rests on: the files of the running revision in the config root, which the thaw reads
//! as the edit of a person, and a pointer that a power cut keeps.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sha2::Digest as _;
use tadoru_core::Revision;
use zone::ZoneId;

use crate::command::{
    COPIES, CommandError, ConfigManager, collect_into, in_root, keep_copy_or, read_recorded, taken,
};
use crate::generation::{ConfigGeneration, FileEntry};
use crate::projected::Record;
use crate::walk::{Directory, Refused, directory_below, parent_of};
use settings::error::ConfigError;

/// What follows where a file that the freeze takes away has no copy.
const NOT_KEPT: &str = "so the freeze leaves the file as it is";

/// The files of one zone in the config root, against those of a revision.
struct Found {
    /// The files that are those of the revision.
    same: BTreeSet<PathBuf>,
    /// The bytes of each other file.
    other: BTreeMap<PathBuf, Vec<u8>>,
}

impl ConfigManager {
    /// Make the files of `zone` in the config root exactly those of the running revision `revision`,
    /// and make them and the pointer durable. A thaw takes each difference as the edit of a person,
    /// so an older text there takes the updates since then away. Nothing can always say who wrote a
    /// file, so this does not ask: each file that it replaces or removes has a copy in `overwritten`
    /// first, and the log names it.
    ///
    /// # Errors
    ///
    /// [`CommandError::ZoneState`] with the cause. No key keeps it, so the same freeze goes through
    /// later.
    pub(super) fn put_files_for_thaw(
        &self,
        zone: &ZoneId,
        revision: Revision,
    ) -> Result<(), CommandError> {
        let refused = |error: ConfigError| {
            let problem = format!(
                "zone {zone} takes no freeze, because the files of revision {revision} are not safe \
                 in the configuration root. Correct the cause, and freeze it again: {}",
                error.problem
            );
            CommandError::ZoneState(ConfigError::invalid(&error.file, "freeze", problem))
        };
        let generation = match self.recorded_generation(revision) {
            Ok(Some(generation)) => generation,
            Ok(None) => {
                let state = &self.roots.state.path;
                let error = ConfigError::invalid(state, "freeze", "the revision has no record");
                return Err(refused(error));
            }
            Err(CommandError::Invalid(error)) => return Err(refused(error)),
            Err(error) => return Err(error),
        };
        self.put_in_root(zone, &generation).map_err(refused)
    }

    fn put_in_root(&self, zone: &ZoneId, generation: &ConfigGeneration) -> Result<(), ConfigError> {
        let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
        let files = files_below(&directory, generation);
        let found = self.found_in_root(&directory, &files)?;
        // The removals first: on a disk that ignores case, the old name of a file finds the new one.
        for (path, bytes) in &found.other {
            if !files.contains_key(path.as_path()) {
                self.put_file(zone, path, Some(bytes), None)?;
            }
        }
        let source = self.generations.directory(generation.revision);
        for (path, entry) in &files {
            if !found.same.contains(*path) {
                let bytes = found.other.get(*path).map(Vec::as_slice);
                self.put_file(zone, path, bytes, Some(&read_recorded(&source, entry)?))?;
            }
        }
        let gone = found.other.keys().map(PathBuf::as_path);
        self.sync_in_root(&files, gone)?;
        self.generations.sync_pointer()?;
        self.record_in_root(&directory, &source, &files)?;
        if !self.found_in_root(&directory, &files)?.is_all_of(&files) {
            let root = self.roots.config.path.join(&directory);
            let problem = "a file changed while the freeze wrote the files";
            return Err(ConfigError::invalid(&root, "freeze", problem));
        }
        Ok(())
    }

    /// What to do about the first file of `zone` in the config root that this server wrote last, and
    /// that is not the one of `generation`. It reads the directory of this zone alone.
    pub(in crate::command) fn left_in_root(
        &self,
        zone: &ZoneId,
        generation: &ConfigGeneration,
    ) -> Result<Option<String>, ConfigError> {
        let directory = Path::new(crate::ZONES_DIR).join(zone.as_str());
        let files = files_below(&directory, generation);
        let found = self.found_in_root(&directory, &files)?;
        let other = found.other.iter().map(|(path, bytes)| {
            let is_held = files.contains_key(path.as_path());
            (path.as_path(), Some(bytes.as_slice()), is_held)
        });
        let is_there = |path: &Path| found.same.contains(path) || found.other.contains_key(path);
        let gone = files.keys().filter(|path| !is_there(path));
        let gone = gone.map(|path| (*path, None, true));
        let left = self.left_from_before(generation.revision, other.chain(gone));
        Ok(left.map(|(_, left)| left))
    }

    /// The files below `directory` in the config root, read as a thaw reads them.
    fn found_in_root(
        &self,
        directory: &Path,
        files: &BTreeMap<&Path, &FileEntry>,
    ) -> Result<Found, ConfigError> {
        let root = &self.roots.config.path;
        let mut found = Found {
            same: BTreeSet::new(),
            other: BTreeMap::new(),
        };
        let held = match directory_below(root, directory) {
            Ok(held) => held,
            Err(Refused::Missing(_)) => return Ok(found),
            Err(refused) => return Err(in_root(refused)),
        };
        let depth = directory.components().count();
        collect_into(
            root,
            &held,
            directory,
            depth,
            (&mut 0, &mut 0),
            &mut |_| {},
            &mut |path, bytes, _| {
                let digest = <[u8; 32]>::from(sha2::Sha256::digest(&bytes));
                match files.get(path.as_path()) {
                    Some(entry) if entry.digest == digest => {
                        found.same.insert(path);
                    }
                    _ => {
                        found.other.insert(path, bytes);
                    }
                }
                Ok(())
            },
        )?;
        Ok(found)
    }

    /// Put `contents` at `path` in the config root, or remove the file there, with a copy of `before`,
    /// its bytes.
    fn put_file(
        &self,
        zone: &ZoneId,
        path: &Path,
        before: Option<&[u8]>,
        contents: Option<&[u8]>,
    ) -> Result<(), ConfigError> {
        let state = &self.roots.state.path;
        let copy = before.map(|bytes| keep_copy_or(state, path, bytes, COPIES, NOT_KEPT));
        let copy = copy.transpose()?;
        let done = match contents {
            Some(contents) => self.write_back(path, contents, before),
            None => self.take_away(path, before.unwrap_or_default()),
        };
        let done = match done {
            Ok(done) => done,
            Err(error) => {
                taken::copied_for_nothing(path, copy);
                return Err(error);
            }
        };
        tracing::warn!(
            zone = zone.as_str(),
            file = path.to_string_lossy().as_ref(),
            copy = copy.unwrap_or_default().to_string_lossy().as_ref(),
            "a file of the zone was not the one of the running revision, so the freeze put that one \
             there; the copy holds the text from before, and is empty where there was no file"
        );
        taken::ended(done.unkept, Ok(()))
    }

    /// Make `files`, and the removal of each of `gone`, durable in the config root. Each error
    /// counts, also where this call wrote nothing: a write before it can still be in the memory alone.
    /// So does the error of a root that is read only. One that is mounted so has nothing to sync and
    /// gives none. A file system that stopped after a fault of the disk gives it. An image that knows
    /// no sync at all is refused too.
    fn sync_in_root<'p>(
        &self,
        files: &BTreeMap<&'p Path, &FileEntry>,
        gone: impl Iterator<Item = &'p Path>,
    ) -> Result<(), ConfigError> {
        let root = &self.roots.config.path;
        for path in files.keys() {
            let (held, name) = parent_of(root, path).map_err(in_root)?;
            let file = held.open_file(&name).map_err(in_root)?;
            // Elsewhere, a file that is open to read takes no sync.
            if cfg!(unix) {
                let synced = file.sync_all();
                synced.map_err(|error| in_root(Refused::Io(root.join(path), error)))?;
            }
        }
        let paths = files.keys().copied().chain(gone);
        let directories: BTreeSet<&Path> =
            paths.flat_map(|path| path.ancestors().skip(1)).collect();
        for directory in directories.into_iter().rev() {
            let held = match directory.as_os_str().is_empty() {
                true => Directory::root(root),
                false => directory_below(root, directory),
            };
            held.and_then(|held| held.sync()).map_err(in_root)?;
        }
        Ok(())
    }

    /// Record `files` as what this server wrote last below `directory`. Where no record is there or
    /// it does not read, none is made: one with the files of this zone alone says of each other file
    /// that a person wrote it.
    fn record_in_root(
        &self,
        directory: &Path,
        source: &Path,
        files: &BTreeMap<&Path, &FileEntry>,
    ) -> Result<(), ConfigError> {
        let state = &self.roots.state.path;
        let Some(mut record) = Record::read(state).usable() else {
            return Ok(());
        };
        let before = record.clone();
        let paths: Vec<PathBuf> = record.paths().collect();
        for path in paths {
            if path.starts_with(directory) && !files.contains_key(path.as_path()) {
                record.remove(&path);
            }
        }
        for (path, entry) in files {
            if !record.holds(path, &entry.digest) {
                record.set(path, &read_recorded(source, entry)?);
            }
        }
        if record == before {
            return Ok(());
        }
        record.write(state)
    }
}

/// The files of `generation` below `directory`.
fn files_below<'g>(
    directory: &Path,
    generation: &'g ConfigGeneration,
) -> BTreeMap<&'g Path, &'g FileEntry> {
    let files = generation.manifest.iter();
    files
        .map(|entry| (entry.path.as_path(), entry))
        .filter(|(path, _)| path.starts_with(directory))
        .collect()
}

impl Found {
    fn is_all_of(&self, files: &BTreeMap<&Path, &FileEntry>) -> bool {
        self.other.is_empty() && self.same.len() == files.len()
    }
}
