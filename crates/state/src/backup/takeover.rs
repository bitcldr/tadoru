//! The checks of a run that replaces the unfinished restore of another archive. Each reads only.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};

use super::keys::OnDisk;
use super::mount_walk::MOST_DEPTH;
use super::{PinnedRoot, SECRET_DIRECTORIES, Staged, Sweep, failed_at, owned_names};
use crate::error::StoreError;

/// The entries of the secrets of the state root, below `secrets/`, `pki/` or `cluster/`, where an
/// entry of the node would stay beside the files of the archive of `staged`. The restore of the
/// other archive may have put it there. In a directory that the archive does not carry, each entry
/// that is no directory stays, at any depth, since the sweep does not walk it. In one that it
/// carries, an entry stays where the sweep does not remove it and the archive does not place a file
/// over it: a link, a pipe, a socket or a device, and a file at a path that the archive leaves
/// sealed. A directory that holds no such entry passes, and so does one that is missing.
///
/// `pki/` and `cluster/` are answered as a whole. Of `secrets/`, the answer is each entry in it, and
/// each entry of the directory of the key of the second factors, in order, because the caller asks for
/// a move of what this gives, and that key and the keys of the signed zones must stay where they are.
/// The keys of the signed zones are never in the answer and are not opened. A restore of an older build
/// can have placed a file there from its archive: it stays.
///
/// # Errors
///
/// A directory on the way that does not read, or a tree deeper than the walk of the mounts goes.
pub fn secrets_left(staged: &Staged, root: &PinnedRoot) -> Result<Vec<PathBuf>, StoreError> {
    let keys = OnDisk::under(root)?;
    let owned = owned_names(staged);
    let sweep = Sweep::of(staged, root.path(), keys.clone());
    let mut left = Vec::new();
    for directory in SECRET_DIRECTORIES {
        let carried = owned.contains(directory);
        let stays = |relative: &Path, kind: FileType| match (carried, kind) {
            (true, FileType::RegularFile) => {
                !sweep.removes_file(relative)
                    && staged.sealed.iter().any(|sealed| sealed == relative)
            }
            // The key of the second factors stays by its own rule, and the seeds of this archive can
            // need it, so nobody has to move it away.
            (false, FileType::RegularFile) => !super::seal_key::is(relative),
            _ => true,
        };
        left.extend(entries_that_stay(root, Path::new(directory), &keys, stays)?);
    }
    Ok(left)
}

/// The paths below `root` to move away for the entries of the directory `relative` that are no
/// directory and that `stays` takes, by the path relative to the root and the type, at any depth to
/// the depth that the walk of the mounts goes: each entry of `secrets/` that is or holds one
/// ([`entry_of`]), and any other directory as a whole. No link is followed: a link is an entry that
/// the directory holds, and so is one at the name of the directory. The directory `keys` is passed
/// over, unopened.
fn entries_that_stay(
    root: &PinnedRoot,
    relative: &Path,
    keys: &OnDisk,
    stays: impl Fn(&Path, FileType) -> bool,
) -> Result<Vec<PathBuf>, StoreError> {
    let whole = || Ok(vec![root.path().join(relative)]);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let failed = |at: &Path, error| failed_at("reading a directory of the secrets", at, error);
    let top = match rustix::fs::openat(root.descriptor(), relative, flags, Mode::empty()) {
        Ok(top) => top,
        Err(rustix::io::Errno::NOENT) => return Ok(Vec::new()),
        Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => return whole(),
        Err(error) => return Err(failed(&root.path().join(relative), error)),
    };
    if keys.is_open(&top, relative)? {
        return Ok(Vec::new());
    }
    let mut open = vec![(
        Dir::new(top).map_err(|error| failed(&root.path().join(relative), error))?,
        relative.to_path_buf(),
    )];
    let each = relative == Path::new("secrets");
    let mut left = Vec::new();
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
        let os_name = std::ffi::OsStr::from_bytes(name.to_bytes());
        let mut here = at.join(os_name);
        let shown = root.path().join(&here);
        let parent = listing.fd().map_err(|error| failed(&shown, error))?;
        if keys.is_entry(parent, os_name, &here)? {
            continue;
        }
        here = (keys.seal_key).spelled(parent, Path::new(os_name), here)?;
        let found = match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => found,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(failed(&shown, error)),
        };
        let kind = FileType::from_raw_mode(found.st_mode);
        if kind != FileType::Directory {
            match stays(&here, kind) {
                false => {}
                true if !each => return whole(),
                // One is enough for its entry of the directory, so the walk goes on at the next.
                true => {
                    let entry = entry_of(relative, &here);
                    open.truncate(entry.components().count());
                    left.push(root.path().join(relative.join(entry)));
                }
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
            .map_err(|error| failed(&shown, error))?;
        if keys.is_open(&below, &here)? {
            continue;
        }
        let below = Dir::new(below).map_err(|error| failed(&shown, error))?;
        open.push((below, here));
    }
    left.sort();
    Ok(left)
}

/// The path from the directory `relative` to its entry that leads to `here`, a path below it. In the directory of the
/// key of the second factors it is the entry of that directory, so nobody moves the key with it.
fn entry_of(relative: &Path, here: &Path) -> PathBuf {
    let parts = match super::seal_key::beside(here) {
        true => 2,
        false => 1,
    };
    let below = here.strip_prefix(relative).unwrap_or(here);
    below.components().take(parts).collect()
}
