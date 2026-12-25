//! What the disk says of a generation that a start or a retry must go on with: it is whole, it is
//! proven wrong, or a read failed and proves nothing. [`Generations::verify`] gives one error for
//! the last two, which is right for a caller that refuses either way. A caller that ends a change
//! for a proven fault, and waits for a disk that does not read, asks here.

use std::collections::BTreeSet;
use std::path::Path;

use settings::error::ConfigError;

use super::{ConfigGeneration, FileEntry, Generations, digest_of};
use crate::walk::{Directory, Refused, parent_of};

/// What [`Generations::judge`] found.
#[derive(Debug)]
pub(crate) enum Judged {
    /// Each file of the record is there with its digest, and no other file is.
    Whole,
    /// The disk read, and it does not hold the generation of the record. A later try finds the same.
    Conflict(ConfigError),
    /// A read failed, or something changed while it was read. A later try can find it whole.
    Unread(ConfigError),
}

impl Generations {
    /// Judge the directory of `generation` against its record.
    pub(crate) fn judge(&self, generation: &ConfigGeneration) -> Judged {
        let Err(error) = self.check(generation) else {
            return Judged::Whole;
        };
        // The check stops at its first error, and its error does not say which kind it is. So each
        // fault is looked for on its own, and only one that was read counts.
        match self.proven_wrong(generation) {
            Some(proven) => Judged::Conflict(proven),
            None => Judged::Unread(error),
        }
    }

    /// The first fault of `generation` that a read which worked proves, or `None`.
    fn proven_wrong(&self, generation: &ConfigGeneration) -> Option<ConfigError> {
        // A store that is not there, as one whose disk is not mounted, says nothing about what it
        // holds.
        drop(Directory::root(&self.root).ok()?);
        let directory = self.directory(generation.revision);
        match std::fs::symlink_metadata(&directory) {
            Ok(found) if found.is_dir() => {}
            Ok(_) => return Some(wrong(&directory, "is not a directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Some(wrong(&directory, "is not there"));
            }
            Err(_) => return None,
        }
        if generation.manifest.is_empty() {
            return Some(wrong(&directory, "was recorded as holding no files"));
        }
        let mut recorded = BTreeSet::new();
        for entry in &generation.manifest {
            if !recorded.insert(entry.path.as_path()) {
                return Some(wrong(&directory.join(&entry.path), "is recorded twice"));
            }
            if let Some(proven) = entry_wrong(&directory, entry) {
                return Some(proven);
            }
        }
        let mut extra = BTreeSet::new();
        crate::command::walk_set(&directory, |path, _, _| {
            if !recorded.contains(path.as_path()) {
                extra.insert(path);
            }
            Ok(())
        })
        .ok()?;
        let path = extra.first()?;
        Some(wrong(
            &directory.join(path),
            "is in the generation and not in what was recorded for it",
        ))
    }
}

fn wrong(path: &Path, problem: &str) -> ConfigError {
    ConfigError::invalid(path, "generation", problem)
}

/// The fault of the file of `entry` under `directory`, where a read proves one.
fn entry_wrong(directory: &Path, entry: &FileEntry) -> Option<ConfigError> {
    let read = parent_of(directory, &entry.path)
        .and_then(|(held, name)| held.read_file(&name, entry.bytes));
    let contents = match read {
        Ok(contents) => contents,
        Err(Refused::Changed(_) | Refused::Io(..) | Refused::Unkept { .. }) => return None,
        Err(
            refused @ (Refused::Missing(_)
            | Refused::Link(_)
            | Refused::NotDirectory(_)
            | Refused::NotRegular(_)
            | Refused::TooLarge { .. }
            | Refused::NotInside(_)),
        ) => return Some(refused.into_config("generation")),
    };
    let path = || directory.join(&entry.path);
    if contents.len() as u64 != entry.bytes {
        return Some(wrong(&path(), "has another length than its record"));
    }
    (digest_of(&contents) != entry.digest)
        .then(|| wrong(&path(), "does not match the hash of its record"))
}
