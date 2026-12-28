//! The file of the key that seals the seeds of the second factors, in an archive and at a restore. The accounts in
//! the state file and this key belong together: seeds with another key open for nobody.
//!
//! So the key follows the accounts. A restore puts the key of an archive in place only where it takes the accounts
//! of that archive too. In every other case the file of this node stays, and no sweep removes it. A backup with no
//! passphrase carries the accounts and leaves the key out.

use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::server_secrets::folds_to;
use super::{Staged, failed_at, hooks, keys};
use crate::error::StoreError;

/// The path of the file from the state root.
pub const SEAL_KEY_FILE: &str = "secrets/accounts/seal.key";
/// The directory of the file.
const DIRECTORY: &str = "secrets/accounts";
/// The temporary file of the making of the key, which is no key yet.
const TEMPORARY: &str = "secrets/accounts/.seal.key.tmp";

/// Whether `relative` is the file of the key.
pub(super) fn is(relative: &Path) -> bool {
    relative == Path::new(SEAL_KEY_FILE)
}

/// Whether `relative` is in the directory of the key.
pub(super) fn beside(relative: &Path) -> bool {
    relative.starts_with(DIRECTORY)
}

/// Whether `relative` is at or below the temporary file of a making of the key, which no archive carries.
pub(super) fn uncommitted(relative: &Path) -> bool {
    relative.starts_with(TEMPORARY)
}

/// Whether `relative` is the exact name of the key or of its temporary file. A backup with no passphrase passes over
/// a regular file there that has no second name. Everything else in the secrets refuses that backup.
pub(super) fn left_out(relative: &Path) -> bool {
    is(relative) || relative == Path::new(TEMPORARY)
}

/// Whether the restore of `staged` leaves the entry `relative` in the archive because it is the key, and the
/// accounts of this node stay.
pub(super) fn without_its_accounts(staged: &Staged, relative: &Path) -> bool {
    is(relative) && staged.accounts().is_none()
}

/// The file of the key and its directory on the disk of one state root, for a walk that must know them. An entry with
/// the exact name is the one, and each entry beside it is an ordinary one, also a second name of the key. A directory
/// that folds case can list an entry in another spelling and in no exact one, and a start still opens the key there. Only
/// then each entry of that directory with the device and the inode of the canonical path is the one. So where the key has
/// two names there, no walk takes either of them away.
#[derive(Debug, Clone, Default)]
pub(super) struct OnDisk {
    /// The device and the inode of the directory. `None` where its exact name is listed, or nothing is there.
    directory: Option<(u64, u64)>,
    /// The same of the file.
    file: Option<(u64, u64)>,
}

impl OnDisk {
    /// The two below the state root at `way` from the open directory `from`. `shown` is that root in an error.
    ///
    /// # Errors
    ///
    /// Where a look fails for another cause than that nothing is there, or that this process cannot reach it, which
    /// then cannot change it either.
    pub(super) fn looked(from: impl AsFd, way: &Path, shown: &Path) -> Result<Self, StoreError> {
        let file = Path::new(hooks::seal_key_at(SEAL_KEY_FILE));
        let look = |path: &Path, canonical: &str| match spelled_otherwise(
            &from,
            &way.join(path),
            Path::new(canonical).file_name().unwrap_or_default(),
        ) {
            Err(Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => Ok(None),
            found => found.map_err(|error| failed_at(LOOK, &shown.join(path), error)),
        };
        Ok(Self {
            directory: look(file.parent().unwrap_or(file), DIRECTORY)?,
            file: look(file, SEAL_KEY_FILE)?,
        })
    }

    /// `relative`, the path from the state root of the entry at `way` from the open directory `from`, or the
    /// canonical path of the key or of its directory where the entry is one of them in another spelling. The
    /// directory above it must have its canonical path in `relative`.
    pub(super) fn spelled(
        &self,
        from: impl AsFd,
        way: &Path,
        relative: PathBuf,
    ) -> Result<PathBuf, StoreError> {
        for (canonical, id) in [(DIRECTORY, self.directory), (SEAL_KEY_FILE, self.file)] {
            let canonical = Path::new(canonical);
            if id.is_none() || relative.parent() != canonical.parent() {
                continue;
            }
            let found = looked_at(&from, way).map_err(|error| failed_at(LOOK, &relative, error))?;
            if found == id {
                return Ok(canonical.to_path_buf());
            }
        }
        Ok(relative)
    }

    /// [`OnDisk::spelled`] of each part of `relative`, for a walk by the path below the state root `root`.
    pub(super) fn spelled_below(
        &self,
        root: &Path,
        relative: &Path,
    ) -> Result<PathBuf, StoreError> {
        let (mut way, mut spelled) = (root.to_path_buf(), PathBuf::new());
        for part in relative {
            way.push(part);
            spelled = self.spelled(rustix::fs::CWD, &way, spelled.join(part))?;
        }
        Ok(spelled)
    }
}

/// What a look for the key does, in its error.
const LOOK: &str = "looking for the key of the second factors";

/// The device and the inode of the entry at `way` from `from`, with no link followed.
fn looked_at(from: impl AsFd, way: &Path) -> Result<Option<(u64, u64)>, Errno> {
    match rustix::fs::statat(from, way, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) => Ok(Some(keys::id(&found))),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

/// [`looked_at`] where the directory of `way` does not list the exact `name`. `None` where it does.
fn spelled_otherwise(
    from: impl AsFd,
    way: &Path,
    name: &OsStr,
) -> Result<Option<(u64, u64)>, Errno> {
    let Some(id) = looked_at(&from, way)? else {
        return Ok(None);
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let above = way.parent().unwrap_or(way);
    let above = rustix::fs::openat(from, above, flags, Mode::empty())?;
    for entry in Dir::read_from(above)? {
        if entry?.file_name().to_bytes() == name.as_encoded_bytes() {
            return Ok(None);
        }
    }
    Ok(Some(id))
}

/// Whether `found` is a regular file with one name. A second name can lie where an archive carries files in the clear.
pub(super) fn alone(found: &Stat) -> bool {
    use rustix::fs::FileType;
    FileType::from_raw_mode(found.st_mode) == FileType::RegularFile && found.st_nlink == 1
}

impl Staged {
    /// Whether the archive holds the key that seals the second factors and the restore leaves it there, because it
    /// does not take the accounts of the archive. A key that no passphrase opened does not count.
    pub fn leaves_the_seal_key(&self) -> bool {
        let key = Path::new(SEAL_KEY_FILE);
        self.manifest.entries.iter().any(|entry| entry.path == key)
            && !self.sealed.iter().any(|sealed| sealed == key)
            && without_its_accounts(self, key)
    }

    /// The staged file of the key that seals the second factors, where the restore puts it in place.
    pub fn seal_key(&self) -> Option<std::path::PathBuf> {
        let key = Path::new(SEAL_KEY_FILE);
        (self.manifest.entries.iter().any(|entry| entry.path == key)
            && super::left::placed(self, key))
        .then(|| self.directory.path().join(super::inside(key)))
    }
}

const UNCOMMITTED_REFUSAL: &str = "is the temporary file of a making of the key that seals the second factors, \
                                   which no archive carries";
const DIRECTORY_REFUSAL: &str =
    "is a file, and that is the name of the directory of the key that seals the second factors";
const BELOW_REFUSAL: &str =
    "is in a directory, and that is the name of the file of the key that seals the second factors";
const CASE_REFUSAL: &str = "spells the name of the key that seals the second factors in another case, and a file \
                            system that folds case takes the two for one";

/// The refusal of `relative`, a path of an archive, where it takes the name of the key for something else: a file at
/// the name of its directory, a path below its file, its temporary file, and each of these names in another case. No
/// build wrote an archive with one of them.
///
/// It copies no part of the path: the check of an archive asks it of each entry.
pub(super) fn refused_in_an_archive(relative: &Path) -> Option<&'static str> {
    let mut parts = relative.to_str()?.split('/');
    let (top, directory) = (parts.next()?, parts.next()?);
    if !folds_to(top, "secrets".chars()) || !folds_to(directory, "accounts".chars()) {
        return None;
    }
    if (top, directory) != ("secrets", "accounts") {
        return Some(CASE_REFUSAL);
    }
    let Some(name) = parts.next() else {
        return Some(DIRECTORY_REFUSAL);
    };
    if folds_to(name, ".seal.key.tmp".chars()) {
        return Some(UNCOMMITTED_REFUSAL);
    }
    if !folds_to(name, "seal.key".chars()) {
        return None;
    }
    match (name == "seal.key", parts.next()) {
        (false, _) => Some(CASE_REFUSAL),
        (true, Some(_)) => Some(BELOW_REFUSAL),
        (true, None) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "seal_key_tests.rs"]
mod tests;
