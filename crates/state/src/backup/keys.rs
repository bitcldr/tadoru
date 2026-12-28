//! The keys of the signed zones, `secrets/dnssec/`, which a restore treats apart from the other
//! secrets: a key file of this node stays, whatever the archive carries, because a key of an
//! archive can be older than a change of the keys. So the sweep, the placement and the rule of the
//! directories that a restore owns each leave them out.
//!
//! An entry of an archive is known by its name ([`holds`]). An entry on the disk is known by the one
//! rule of [`OnDisk`]: by its exact path, and a directory also by its device and inode, because a
//! directory that folds case can list the directory of the keys in another spelling.

use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Stat};
use rustix::io::Errno;

use super::{PinnedRoot, failed_at, hooks};
use crate::error::StoreError;

/// The name of the directory, in `secrets/`.
const NAME: &str = "dnssec";

const PARTS: [&str; 2] = ["secrets", NAME];

/// Why an archive that holds another path there than the key file of a zone
/// ([`super::key_files::zone_of`]) is refused, after the path.
pub(super) const REFUSAL: &str = "is in the directory of the keys of the signed zones, where a \
     backup writes only the file keys.toml of a zone";

/// Whether `path` of an archive, relative to the state root, is the directory of these keys or below
/// it. In any case, because a volume that ignores case takes `secrets/DNSSEC` for it.
pub(super) fn holds(path: &Path) -> bool {
    let mut parts = path.components();
    PARTS.iter().all(|wanted| {
        matches!(parts.next(), Some(Component::Normal(part)) if part.eq_ignore_ascii_case(wanted))
    })
}

/// The directory of these keys on the disk below one state root, for every walk that must leave it
/// alone. An entry is that directory where its path from the state root is exactly `secrets/dnssec`,
/// whatever stands there and whenever it came, or where it is a directory with the device and the
/// inode that a look for that path found first. The second part holds for a listing in another
/// spelling, for a second mount of the directory, and for a directory that a rename moved since. A
/// file has no such part, because a hard link gives a file a second name.
///
/// A walk asks twice: [`OnDisk::is_entry`] before it opens an entry, and [`OnDisk::is_open`] of what
/// it opened, before it reads or deletes there, because a rename between the two can put this
/// directory under the name of another one.
#[derive(Debug, Clone, Default)]
pub(super) struct OnDisk {
    /// The state root, for a walk by the path. Empty in the default, which then takes no path.
    root: PathBuf,
    id: Option<(u64, u64)>,
    /// The key of the second factors, which the same walks know by its device and inode too.
    pub(super) seal_key: super::seal_key::OnDisk,
}

impl OnDisk {
    /// The directory below the pinned root `root`.
    ///
    /// # Errors
    ///
    /// Where the look fails for another cause than that nothing is there, or that this process
    /// cannot reach it, which then cannot change it either.
    pub(super) fn under(root: &PinnedRoot) -> Result<Self, StoreError> {
        Self::looked(root.descriptor(), Path::new(""), root.path())
    }

    /// The directory below the state root at the path `state_root`, for a caller that only reads.
    ///
    /// # Errors
    ///
    /// As [`OnDisk::under`].
    pub(super) fn at(state_root: &Path) -> Result<Self, StoreError> {
        Self::looked(rustix::fs::CWD, state_root, state_root)
    }

    fn looked(from: impl AsFd, way: &Path, state_root: &Path) -> Result<Self, StoreError> {
        let path = Path::new(PARTS[0]).join(hooks::keys_name(NAME));
        let seal_key = super::seal_key::OnDisk::looked(&from, way, state_root)?;
        let id = match rustix::fs::statat(from, way.join(&path), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => Some(id(&found)),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => None,
            Err(error) => return Err(failed_at(LOOK, &state_root.join(path), error)),
        };
        let root = state_root.to_path_buf();
        Ok(Self { root, id, seal_key })
    }

    /// The rule: whether the entry at `relative` from the state root is this directory. `found` reads
    /// its status, or `None` where nothing is there.
    fn is(
        &self,
        relative: &Path,
        found: impl FnOnce() -> Result<Option<Stat>, Errno>,
    ) -> Result<bool, StoreError> {
        if relative == Path::new(PARTS[0]).join(PARTS[1]) {
            return Ok(true);
        }
        if self.id.is_none() {
            return Ok(false);
        }
        let found = found().map_err(|error| failed_at(LOOK, &self.root.join(relative), error))?;
        Ok(found.is_some_and(|found| {
            FileType::from_raw_mode(found.st_mode) == FileType::Directory
                && self.id == Some(id(&found))
        }))
    }

    /// Whether the entry `name` of the open directory `directory` is this directory, by the rule of
    /// the type. `relative` is its path from the state root.
    pub(super) fn is_entry(
        &self,
        directory: impl AsFd,
        name: &OsStr,
        relative: &Path,
    ) -> Result<bool, StoreError> {
        let is = self.is(relative, || {
            match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => Ok(None),
                found => found.map(Some),
            }
        })?;
        if !is {
            hooks::judged(relative);
        }
        Ok(is)
    }

    /// Whether the directory that a walk opened at `relative` is this one, by the same rule.
    pub(super) fn is_open(
        &self,
        directory: impl AsFd,
        relative: &Path,
    ) -> Result<bool, StoreError> {
        self.is(relative, || rustix::fs::fstat(directory).map(Some))
    }

    /// The path from the state root of `path`, for a walk by the path.
    pub(super) fn relative<'a>(&self, path: &'a Path) -> &'a Path {
        match self.root.as_os_str().is_empty() {
            true => path,
            false => path.strip_prefix(&self.root).unwrap_or(path),
        }
    }

    /// Whether `relative` is this directory below the pinned root `root`, or a path below it.
    pub(super) fn holds(&self, root: &PinnedRoot, relative: &Path) -> Result<bool, StoreError> {
        for above in relative.ancestors().filter(|above| *above != Path::new("")) {
            if self.is_entry(root.descriptor(), above.as_os_str(), above)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// What a look for the directory of these keys does, in its error.
const LOOK: &str = "looking for the keys of the signed zones";

/// The device and the inode of a status.
// The types of `st_dev` and `st_ino` differ between the backends of rustix.
#[allow(clippy::unnecessary_cast)]
pub(super) fn id(found: &Stat) -> (u64, u64) {
    (found.st_dev as u64, found.st_ino as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "keys_tests.rs"]
mod tests;
