//! The staging of a restore in the state root: the chain of checks that makes the state root a
//! safe place, the folder with its room, the stale folders that a preview names, and their removal
//! at the start of the server.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use super::super::{Message, PinnedRoot, StoreError, failed_at};
use super::{Folder, Place, RESTORE_PREFIX, SLACK, stale, walked};

impl Place {
    /// The place of the staging of a restore: the state root `root`. No other user can put a name
    /// there, and no other run of this user stages there, where each link of this chain holds:
    ///
    /// 1. the caller holds the claim of the state root, so no other restore and no start runs;
    /// 2. group and other cannot write the state root, by the mode of its descriptor, sticky or
    ///    not;
    /// 3. the walk of a safe path passes on its real path, each part above it;
    /// 4. the folder of the walk is the state root that the run holds, by its device and inode.
    ///
    /// The refusal names the link that failed.
    pub fn state_root(root: &PinnedRoot) -> Result<Self, StoreError> {
        let refused = |why: String| {
            StoreError::failed(
                "checking the state root as the place to stage the restore",
                &Message(format!(
                    "{why}. A restore stages in the state root, so it needs a state root that only \
                     this user and root can change. Nothing was replaced"
                )),
            )
        };
        let shown = root.path();
        let pinned = rustix::fs::fstat(root.descriptor())
            .map_err(|error| failed_at("reading the state root", shown, error))?;
        if pinned.st_mode & 0o022 != 0 {
            return Err(refused(format!(
                "{} is not safe: group or other can write it (mode {:04o})",
                shown.display(),
                pinned.st_mode & 0o7777
            )));
        }
        let (folder, path) = walked(shown).map_err(refused)?;
        let found = rustix::fs::fstat(&folder)
            .map_err(|error| failed_at("reading the state root", shown, error))?;
        if (found.st_dev, found.st_ino) != (pinned.st_dev, pinned.st_ino) {
            return Err(refused(format!(
                "{} no longer names the state root that this run holds",
                path.display()
            )));
        }
        Ok(Self {
            folder,
            path,
            fell_back: None,
        })
    }
}

/// The paths in `place` that start with `prefix`, which a preview names and removes none of.
pub fn left_in(place: &Place, prefix: &str) -> Result<Vec<PathBuf>, StoreError> {
    let listing = place.listing()?;
    let mut found = Vec::new();
    for entry in rustix::fs::Dir::read_from(&listing)
        .map_err(|error| failed_at("reading the place of the staging", &place.path, error))?
    {
        let entry = entry
            .map_err(|error| failed_at("reading the place of the staging", &place.path, error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes.starts_with(prefix.as_bytes()) {
            found.push(place.path.join(OsString::from_vec(bytes.to_vec())));
        }
    }
    found.sort();
    Ok(found)
}

/// The staging folder of a restore in `place`, where it has room for `bytes`, the files that the
/// archive unpacks to, with [`SLACK`] to spare.
pub(in crate::backup) fn for_restore(place: &Place, bytes: u64) -> Result<Folder, StoreError> {
    crate::backup::hooks::staging_asked(bytes);
    place.room(
        bytes.saturating_add(SLACK),
        "the staged archive of the restore",
    )?;
    Folder::make(place, RESTORE_PREFIX, false)
}

/// At the start of the server, under the claim of the state root at `state_root`: remove each stale
/// staging folder of a restore there, by the chain of [`Place::state_root`], and the kept list of
/// the redactions of a restore where no mark stands. The log says each one, and why nothing went
/// where a check refused.
pub fn restore_staging_swept(state_root: &Path) {
    let swept = PinnedRoot::open(state_root).and_then(|root| {
        let found = stale(&Place::state_root(&root)?, RESTORE_PREFIX, false)?;
        let list = match crate::backup::unfinished(state_root) {
            true => false,
            false => crate::backup::kept_list::removed(&root)?,
        };
        Ok((found, list))
    });
    match swept {
        Ok((found, list)) => {
            for stale in found {
                tracing::warn!(%stale, "a staging folder of a restore that stopped");
            }
            if list {
                tracing::warn!(
                    path = %crate::backup::kept_list::path(state_root).display(),
                    "removed the kept list of the redactions of a restore whose mark is gone"
                );
            }
        }
        Err(error) => tracing::warn!(
            %error,
            "the staging folders that a restore left in the state root were not looked at"
        ),
    }
}

/// The bytes of `telemetry.place` that a restore can write, at most.
const PLACE_BYTES: u64 = 4096;

/// Refuse the restore of `staged` into `root` before its mark, where the state root has too little
/// room for what the files of the restore write there: each file that the put in place copies from
/// the staging folder, which stays until the end, and `telemetry.place`, with [`SLACK`] to spare.
/// A run calls it after the build of the new state file in the state root, so the free room
/// already counts that file. The blocks that the sweep surely frees count as free: see [`freed`].
/// The password that the restore removes after every other write does not.
/// The refusal says that nothing was replaced.
pub fn room_before_mark(
    staged: &crate::backup::Staged,
    root: &PinnedRoot,
) -> Result<(), StoreError> {
    use crate::backup::{under_parts, under_witness_copy};
    let written = staged
        .manifest
        .entries
        .iter()
        .filter(|entry| {
            !staged.left_in_archive(&entry.path)
                && !under_witness_copy(&entry.path)
                && !under_parts(&entry.path)
        })
        .fold(PLACE_BYTES, |sum, entry| sum.saturating_add(entry.bytes));
    // The password that the restore changes last goes after every other write, so its blocks free
    // nothing that those writes can use, and they count as taken.
    let last = root.path().join(crate::backup::changed_last());
    let removed = crate::backup::would_remove(staged, root.path())?
        .iter()
        .filter(|path| **path != last)
        .fold(0u64, |sum, path| sum.saturating_add(freed(path)));
    let needed = written.saturating_add(SLACK).saturating_sub(removed);
    let free = free_of_root(root)?;
    match free >= needed {
        true => Ok(()),
        false => Err(StoreError::failed(
            "checking the room of the restore",
            &Message(format!(
                "{} has {free} bytes free, and the restore, with the files that it puts in place, \
                 needs {needed} bytes there, {SLACK} of them to spare. Nothing was replaced. Free \
                 some room there, and run the same archive again",
                root.path().display()
            )),
        )),
    }
}

/// The bytes that the sweep surely frees where it removes `path`: the blocks of a regular file
/// with one link. A file with another link frees no block when one of its names goes, a sparse
/// file frees its blocks and not its length, and a path that does not read frees nothing that
/// the run can count.
fn freed(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() && metadata.nlink() == 1 => {
            metadata.blocks().saturating_mul(512)
        }
        _ => 0,
    }
}

/// The bytes free for this user on the file system of the state root `root`.
fn free_of_root(root: &PinnedRoot) -> Result<u64, StoreError> {
    let path = root.path();
    if let Some(free) = hooks::free_room::free_of(path) {
        return Ok(free);
    }
    if let Some(free) = super::hooks::free_of(path) {
        return Ok(free);
    }
    let stat = rustix::fs::fstatvfs(root.descriptor())
        .map_err(|error| failed_at("reading the room of the state root", root.path(), error))?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// The room of a restore that a test of the binary gives.
pub(super) mod hooks {
    /// The free room of the state root that a test of another crate gives the check before the mark,
    /// in place of the room of its disk. Only the feature `test-support` builds it, and only in a
    /// build with debug assertions.
    #[cfg(all(debug_assertions, feature = "test-support"))]
    pub mod free_room {
        use std::cell::RefCell;
        use std::path::Path;

        type Free = Box<dyn Fn(&Path) -> Option<u64>>;

        thread_local! {
            static FREE: RefCell<Option<Free>> = RefCell::new(None);
        }

        /// Give the check before the mark of each restore on this thread the free room that `free`
        /// gives for the state root, where it gives one, or the room of the disk with `None`.
        pub fn set(free: Option<Free>) {
            FREE.with(|hook| *hook.borrow_mut() = free);
        }

        pub(in crate::backup::staging::restore) fn free_of(root: &Path) -> Option<u64> {
            FREE.with(|hook| hook.borrow().as_ref().and_then(|free| free(root)))
        }
    }

    /// Outside the feature `test-support`, or in a build without debug assertions, the check reads
    /// the room of the disk.
    #[cfg(not(all(debug_assertions, feature = "test-support")))]
    pub(in crate::backup::staging::restore) mod free_room {
        pub(in crate::backup::staging::restore) fn free_of(_: &std::path::Path) -> Option<u64> {
            None
        }
    }
}
