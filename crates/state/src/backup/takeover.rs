//! The checks of a run that replaces the unfinished restore of another archive. Each reads only.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};

use super::mount_walk::MOST_DEPTH;
use super::{PinnedRoot, SECRET_DIRECTORIES, Staged, Sweep, failed_at, owned_names};
use crate::error::StoreError;

/// The first directory of the secrets of the state root, `secrets/`, `pki/` or `cluster/`, where an
/// entry of the node would stay beside the files of the archive of `staged`. The restore of the other
/// archive may have put it there. In a directory that the archive does not carry, each entry that is
/// no directory stays, at any depth, since the sweep does not walk it. In one that it carries, an
/// entry stays where the sweep does not remove it and the archive does not place a file over it:
/// a link, a pipe, a socket or a device, and a file at a path that the archive leaves sealed. A
/// directory that holds no such entry passes, and so does one that is missing.
///
/// # Errors
///
/// A directory on the way that does not read, or a tree deeper than the walk of the mounts goes.
pub fn secrets_left(staged: &Staged, root: &PinnedRoot) -> Result<Option<PathBuf>, StoreError> {
    let owned = owned_names(staged);
    let sweep = Sweep::of(staged, root.path());
    for directory in SECRET_DIRECTORIES {
        let carried = owned.contains(directory);
        let stays = |relative: &Path, kind: FileType| match (carried, kind) {
            (true, FileType::RegularFile) => {
                !sweep.removes_file(relative)
                    && staged.sealed.iter().any(|sealed| sealed == relative)
            }
            _ => true,
        };
        if holds_one_that_stays(root, Path::new(directory), stays)? {
            return Ok(Some(root.path().join(directory)));
        }
    }
    Ok(None)
}

/// Whether the directory `relative` of `root` holds an entry that is no directory and that `stays`
/// takes, by its path relative to the root and its type, at any depth to the depth that the walk of
/// the mounts goes. No link is followed: a link is an entry that the directory holds, and so is one
/// at the name of the directory.
fn holds_one_that_stays(
    root: &PinnedRoot,
    relative: &Path,
    stays: impl Fn(&Path, FileType) -> bool,
) -> Result<bool, StoreError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let failed = |at: &Path, error| failed_at("reading a directory of the secrets", at, error);
    let top = match rustix::fs::openat(root.descriptor(), relative, flags, Mode::empty()) {
        Ok(top) => top,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => return Ok(true),
        Err(error) => return Err(failed(&root.path().join(relative), error)),
    };
    let mut open = vec![(
        Dir::new(top).map_err(|error| failed(&root.path().join(relative), error))?,
        relative.to_path_buf(),
    )];
    while let Some(depth) = open.len().checked_sub(1) {
        let (listing, at) = &mut open[depth];
        let entry = match listing.next() {
            Some(Ok(entry)) => entry,
            None => {
                open.pop();
                continue;
            }
            Some(Err(error)) => return Err(failed(&root.path().join(&*at), error)),
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let here = at.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        let shown = root.path().join(&here);
        let parent = listing.fd().map_err(|error| failed(&shown, error))?;
        let found = match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => found,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(failed(&shown, error)),
        };
        let kind = FileType::from_raw_mode(found.st_mode);
        if kind != FileType::Directory {
            if stays(&here, kind) {
                return Ok(true);
            }
            continue;
        }
        // The state root counts as a level, as in the walk of the mounts.
        if depth + 2 >= MOST_DEPTH {
            return Err(StoreError::failed(
                "reading a directory of the secrets",
                &super::Message(format!(
                    "{} is deeper than {MOST_DEPTH} directories, which this check walks",
                    shown.display()
                )),
            ));
        }
        let below = rustix::fs::openat(parent, name, flags, Mode::empty())
            .and_then(Dir::new)
            .map_err(|error| failed(&shown, error))?;
        open.push((below, here));
    }
    Ok(false)
}
