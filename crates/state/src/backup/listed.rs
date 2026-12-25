//! The walks of a directory by its path that a backup and the preview of a restore do. Neither
//! follows a link.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::keys::OnDisk;
use super::{Message, failed_at};
use crate::error::StoreError;

/// Each entry of the directory at `path` with its type, less the directory of the keys of the signed
/// zones. `None` where `path` turns out to be that directory once it is open, which then nothing
/// reads. No link is followed. `doing` names the walk in an error.
pub(super) fn entries_of(
    path: &Path,
    keys: &OnDisk,
    doing: &'static str,
) -> Result<Option<Vec<(PathBuf, FileType)>>, StoreError> {
    let failed = |at: &Path, error| failed_at(doing, at, error);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let opened = rustix::fs::open(path, flags, Mode::empty()).map_err(|error| match error {
        Errno::LOOP | Errno::NOTDIR => StoreError::failed(
            doing,
            &Message(format!(
                "{} is a link or no directory, and neither a backup nor a restore follows a link",
                path.display()
            )),
        ),
        error => failed(path, error),
    })?;
    let relative = keys.relative(path);
    if keys.is_open(&opened, relative)? {
        return Ok(None);
    }
    let mut found = Vec::new();
    for entry in Dir::read_from(&opened).map_err(|error| failed(path, error))? {
        let entry = entry.map_err(|error| failed(path, error))?;
        let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." || keys.is_entry(&opened, name, &relative.join(name))? {
            continue;
        }
        let at = path.join(name);
        let kind = match entry.file_type() {
            FileType::Unknown => rustix::fs::statat(&opened, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|found| FileType::from_raw_mode(found.st_mode))
                .map_err(|error| failed(&at, error))?,
            kind => kind,
        };
        found.push((at, kind));
    }
    Ok(Some(found))
}

/// Every file under a directory, as (path relative to `against`, full path).
pub(super) fn walk(
    directory: &Path,
    against: &Path,
) -> Result<Vec<(PathBuf, PathBuf)>, StoreError> {
    walk_but(directory, against, &OnDisk::default())
}

/// [`walk`] that leaves out the directory of the keys of the signed zones, unopened: what it holds
/// is no ground for a refusal of the caller, which does not touch it.
pub(super) fn walk_but(
    directory: &Path,
    against: &Path,
    keys: &OnDisk,
) -> Result<Vec<(PathBuf, PathBuf)>, StoreError> {
    // The directory this starts from, before anything is read out of it. Every entry
    // inside is checked for being a link, and the root itself was not: a `generations`
    // replaced by a link to somewhere else was read through, so a backup copied files
    // from outside the state root and the restore's sweep **deleted** them. The test
    // that was supposed to catch it counted the files left in the other directory, which
    // cannot tell "wrote nothing" from "deleted everything". Found by review.
    let start = std::fs::symlink_metadata(directory)
        .map_err(|error| StoreError::failed("reading a directory to back it up", &error))?;
    if start.file_type().is_symlink() {
        return Err(StoreError::failed(
            "reading a directory to back it up",
            &Message(format!(
                "{} is a link, and neither a backup nor a restore follows one",
                directory.display()
            )),
        ));
    }

    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let Some(entries) = entries_of(&next, keys, "reading a directory to back it up")? else {
            continue;
        };
        // The entry's own type, which does not follow a link. A symlinked directory here was once
        // descended into: a backup then copied whatever it pointed at, and the restore's removal
        // sweep deleted files outside both roots on the way past. A link is skipped rather than
        // followed, and rather than being treated as the file it names. Found by review, and it was
        // the worst defect in this file.
        for (path, kind) in entries {
            if kind.is_symlink() {
                tracing::warn!(
                    path = %path.display(),
                    "a link inside a storage root is skipped rather than followed"
                );
                continue;
            }
            if kind.is_dir() {
                waiting.push(path);
                continue;
            }
            if !kind.is_file() {
                tracing::warn!(
                    path = %path.display(),
                    "something inside a storage root is not a file, so it is skipped"
                );
                continue;
            }
            let relative = path.strip_prefix(against).unwrap_or(&path).to_path_buf();
            found.push((relative, path));
        }
    }
    found.sort();
    Ok(found)
}

/// Every directory below `directory`, not following a link, and not `directory` itself. The
/// directory of the keys of the signed zones is left out: a name goes in only after the open of it
/// found another directory.
pub(super) fn directories_in(directory: &Path, keys: &OnDisk) -> Result<Vec<PathBuf>, StoreError> {
    let start = std::fs::symlink_metadata(directory)
        .map_err(|error| StoreError::failed("reading a directory a restore owns", &error))?;
    if start.file_type().is_symlink() {
        return Err(StoreError::failed(
            "reading a directory a restore owns",
            &Message(format!(
                "{} is a link, and a restore does not follow one",
                directory.display()
            )),
        ));
    }
    let mut found = Vec::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        let Some(entries) = entries_of(&next, keys, "reading a directory a restore owns")? else {
            continue;
        };
        let inside = entries.into_iter().filter(|(_, kind)| kind.is_dir());
        waiting.extend(inside.map(|(path, _)| path));
        if next != directory {
            found.push(next);
        }
    }
    Ok(found)
}
