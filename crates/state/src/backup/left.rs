//! What a restore leaves at a path of the state root, by the same rules that the restore itself
//! runs: which entry it places, at which mode, and which file its sweep removes. A check before the
//! mark of a restore reads it, so it can tell what the next start meets at a path without making the
//! change. The rules are shared functions that [`super::put_in_place`], the sweep and the listings
//! call too, so the answer here cannot drift from what the restore does.

use std::path::{Path, PathBuf};

use super::{
    COPIES, Manifest, PinnedRoot, RESTORED_FILE_MODE, SIDE_FILES, Staged, Sweep, TREE,
    in_secret_directory, is_database, owned_names, under_parts, under_witness_copy,
};

/// The extension of the temporary name beside each file that a restore places. The restore
/// removes whatever stands at that name before it writes the temporary.
pub(super) const TEMPORARY: &str = "restoring";

/// What a restore leaves at one path of the state root, if it finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// The restore does not touch the path: what is there now stays.
    Stays,
    /// The restore places the staged file `staged` there, owned by the user that runs the restore,
    /// with the mode `mode`.
    Placed { staged: PathBuf, mode: u32 },
    /// The sweep removes the file that is there now, where one is.
    Removed,
    /// The rules cannot tell.
    Unknown(Why),
}

/// Why [`left_at`] cannot tell what a restore leaves at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A side effect of the run writes, moves or deletes the name: a temporary of a placed file, a
    /// side file of a database, a name at the top of the state root, a folder of a stage, a key
    /// file of a signed zone, the generations that the adoption writes, or the copies of
    /// overwritten edits.
    SideEffect,
    /// An entry that is no regular file stands at the path, or a link or no directory stands on
    /// the way to it.
    NotAFile,
    /// The entry at the path, or a directory on the way, does not read.
    Unread,
}

/// Whether the restore puts the entry `path` of its archive in place: not left in the archive
/// (sealed, held back, or of a revision that it leaves out), not under the copy of the serial
/// witness, not under `parts/`, which goes in through the copy of a part, and no key of a signed
/// zone.
pub(super) fn placed(staged: &Staged, path: &Path) -> bool {
    !staged.left_in_archive(path)
        && !under_witness_copy(path)
        && !under_parts(path)
        && !super::keys::holds(path)
}

/// The mode that the restore gives the file that it places at `path`: owner-only for a secret, a
/// database and the tree of the query log, and the mode of a file of the configuration elsewhere.
pub(super) fn placed_mode(path: &Path) -> u32 {
    if in_secret_directory(path) || is_database(path) || path.starts_with(TREE) {
        crate::open::DATABASE_MODE
    } else {
        RESTORED_FILE_MODE
    }
}

/// The mode that the directory `relative` on the way to a placed file has after the restore, where
/// it has the mode `found` now and the restore wants `wanted`. `secrets/` and each directory below it
/// get the exact mode, which a start wants of them. Elsewhere the restore sets the mode only where
/// its low nine bits differ, and its `chmod` then clears the bits of set-user, set-group and sticky
/// too. Where the low bits already match, it leaves the directory as it is, high bits and all.
pub fn directory_mode_left(relative: &Path, found: u32, wanted: u32) -> u32 {
    match found & 0o777 == wanted && !super::server_secrets::exact(relative) {
        true => found & 0o7777,
        false => wanted,
    }
}

/// What a restore of `staged` into the pinned state root `root` leaves at `relative`, a path from
/// the state root, if it finishes. It reads the entry at the path now, through directories opened
/// from the handle of `root` with no link followed, and changes nothing. The first rule that fits
/// decides:
///
/// 1. A name that a side effect of the run touches is [`Why::SideEffect`].
/// 2. An entry of the archive at the exact path that the restore places is [`Left::Placed`]: the
///    placement renames over whatever stands there.
/// 3. An entry now that is no regular file, or a link or no directory on the way, is
///    [`Why::NotAFile`]: the sweep refuses or leaves such an entry, and the start follows links.
/// 4. A path under a directory that the restore owns, which its sweep removes, is [`Left::Removed`].
/// 5. Anything else stays.
pub fn left_at(staged: &Staged, root: &PinnedRoot, relative: &Path) -> Left {
    if side_effect(relative) {
        return Left::Unknown(Why::SideEffect);
    }
    if staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == relative && placed(staged, &entry.path))
    {
        return Left::Placed {
            staged: staged.directory.path().join(super::inside(relative)),
            mode: placed_mode(relative),
        };
    }
    if let Err(why) = a_file_or_nothing(root, relative) {
        return Left::Unknown(why);
    }
    let owned = owned_names(staged)
        .into_iter()
        .any(|owned| relative.starts_with(owned));
    // The sweep passes over the directory of the keys of the signed zones and what it holds, and
    // the step of the keys decides by itself what it puts there.
    match super::keys::OnDisk::under(root).and_then(|keys| keys.holds(root, relative)) {
        Err(_) => Left::Unknown(Why::Unread),
        Ok(true) => Left::Unknown(Why::SideEffect),
        Ok(false) => {
            let sweep = Sweep::of(staged, root.path(), super::keys::OnDisk::default());
            match owned && sweep.removes_file(relative) {
                true => Left::Removed,
                false => Left::Stays,
            }
        }
    }
}

/// Whether a side effect of a run of a restore writes, moves or deletes the name `relative`.
fn side_effect(relative: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let mut parts = relative.components();
    let Some(first) = parts.next().map(|first| first.as_os_str()) else {
        return true;
    };
    // A file right at the top: the state file and its markers, the names of a publication, the
    // records of the projection and of the owed lists, the marks, the locks, and the probes of the
    // setup. The run writes, moves or deletes many of them.
    if parts.next().is_none() {
        return true;
    }
    let first_bytes = first.as_bytes();
    let prefixed = super::staging::PREFIXES
        .iter()
        .chain([&crate::state_file::SCRATCH_PREFIX])
        .any(|prefix| first_bytes.starts_with(prefix.as_bytes()));
    // The adoption writes a generation and its prune deletes old ones, and the projection keeps a
    // copy of an edit under `COPIES`.
    if prefixed || first == "generations" || first == COPIES {
        return true;
    }
    let Some(name) = relative.file_name() else {
        return true;
    };
    let name = name.as_bytes();
    Path::new(std::ffi::OsStr::from_bytes(name))
        .extension()
        .is_some_and(|extension| extension == TEMPORARY)
        || SIDE_FILES.iter().any(|side| {
            name.len()
                .checked_sub(side.len())
                .and_then(|at| name.get(at..))
                .is_some_and(|end| end.eq_ignore_ascii_case(side.as_bytes()))
        })
}

/// Whether the entry at `relative` under the pinned root is a regular file or nothing, read with
/// no link followed.
fn a_file_or_nothing(root: &PinnedRoot, relative: &Path) -> Result<(), Why> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut opened = rustix::fs::openat(root.descriptor(), ".", flags, Mode::empty())
        .map_err(|_| Why::Unread)?;
    let parts: Vec<_> = relative.components().collect();
    let Some((last, way)) = parts.split_last() else {
        return Err(Why::NotAFile);
    };
    for part in way {
        opened = match rustix::fs::openat(&opened, part.as_os_str(), flags, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::NOTDIR | Errno::LOOP) => return Err(Why::NotAFile),
            Err(_) => return Err(Why::Unread),
        };
    }
    match rustix::fs::statat(&opened, last.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile => Ok(()),
        Ok(_) => Err(Why::NotAFile),
        Err(Errno::NOENT) => Ok(()),
        Err(_) => Err(Why::Unread),
    }
}

/// Whether a run of the restore of `manifest` without the passphrase can finish over the mark that
/// stands in `root`, if any: the mark allows a run that leaves every encrypted entry sealed. True
/// where no mark stands, and false where the mark does not read.
pub fn passphrase_can_be_left_out(root: &PinnedRoot, manifest: &Manifest) -> bool {
    let sealed: Vec<PathBuf> = manifest
        .entries
        .iter()
        .filter(|entry| entry.encrypted)
        .map(|entry| entry.path.clone())
        .collect();
    super::mark_allows(root, manifest, &sealed).is_ok()
}

impl Sweep {
    /// Whether the sweep removes the file at `relative` in a directory that it owns: the archive
    /// does not carry that exact path, and it is no file that the sweep of the tree keeps. The walks
    /// of the sweep pass over the keys of the signed zones before they ask.
    pub(super) fn removes_file(&self, relative: &Path) -> bool {
        !self.carried.contains(relative) && !super::tree::stays(relative)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "left_tests.rs"]
mod tests;
