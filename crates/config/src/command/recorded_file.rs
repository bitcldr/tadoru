//! One file of a revision, read alone and held to the record of the revision.

use tadoru_core::Revision;

use super::{CommandError, ConfigManager, read_recorded};
use crate::generation::ConfigGeneration;
use settings::error::ConfigError;

#[cfg(test)]
thread_local! {
    /// How many times this thread read the record of a revision from the ledger.
    pub(crate) static RECORD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl ConfigManager {
    /// One file of a revision, read alone, as the manifest recorded for the revision holds it.
    ///
    /// `None` where the revision holds no file at `path`. The read follows no link, waits on no
    /// pipe, stops at the bound of the file's kind, and refuses bytes other than the recorded
    /// ones ([`read_recorded`]). A revision with no record is refused, because there is nothing to
    /// hold its file to, and so is a file in the generation that its manifest does not name: that
    /// is a generation nobody recorded, which [`Generations::verify`] refuses as well. For a
    /// caller that wants one file of a generation that can hold `MAX_TOTAL_BYTES`:
    /// [`ConfigManager::files_of`] reads the whole of it.
    ///
    /// The problem of each refusal says what is wrong with the file and not where the state root
    /// is, so a caller can show it without the path.
    ///
    /// [`Generations::verify`]: crate::generation::Generations::verify
    pub fn file_of(
        &self,
        revision: Revision,
        path: &std::path::Path,
    ) -> Result<Option<Vec<u8>>, CommandError> {
        let record = self.recorded_generation(revision)?;
        self.file_in(revision, record.as_ref(), path)
    }

    /// [`ConfigManager::file_of`] for a caller that read the record of `revision` already, with `None`
    /// where the revision has no record. The record holds every file of the revision, so a caller of
    /// many files reads it once.
    pub(super) fn file_in(
        &self,
        revision: Revision,
        record: Option<&ConfigGeneration>,
        path: &std::path::Path,
    ) -> Result<Option<Vec<u8>>, CommandError> {
        let directory = self.generations.directory(revision);
        let Some(generation) = record else {
            return Err(CommandError::Invalid(ConfigError::invalid(
                &directory.join(path),
                "generation",
                "has no record of its revision to hold it to",
            )));
        };
        // A name the walk skips is not a file of the revision to [`ConfigManager::files_of`]
        // either, so the two agree about what a revision holds.
        // Nor is a path that is not one inside the generation: absolute, empty, or with a `..`.
        // The look at the disk below must not step outside it.
        let inside = path.components().next().is_some()
            && path
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
        if !inside || crate::watcher::skipped(path).is_some() {
            return Ok(None);
        }
        if let Some(entry) = generation.manifest.iter().find(|entry| entry.path == path) {
            return read_recorded(&directory, entry)
                .map(Some)
                .map_err(CommandError::Invalid);
        }
        // Not in the manifest, and so not in the revision, unless it is on the disk anyway.
        // Answering "no such file" for one that is there hid the damage. Review found it.
        let there = directory.join(path);
        match std::fs::symlink_metadata(&there) {
            Ok(_) => Err(CommandError::Invalid(ConfigError::invalid(
                &there,
                "generation",
                "is in the generation and not in what was recorded for it",
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CommandError::Invalid(ConfigError::unreadable(
                &there, &error,
            ))),
        }
    }
}
