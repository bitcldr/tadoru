//! A walk of the directories below a root that finds a mount point below it, on a system whose
//! mount table does not name each mount in full, as macOS: a directory on another device than the
//! root. Each directory is listed through a descriptor that the walk holds, and each child opens
//! through the descriptor of its parent with no link followed, before its device is read. So a link
//! put in place of a directory during the walk is never followed.

use std::ffi::OsStr;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The most directories that the walk reads below a root.
const MOST_DIRECTORIES: usize = 1_000_000;

/// The most levels of directories that the walk goes down.
const MOST_DEPTH: usize = 512;

/// The flags of each open of the walk: a directory, with no link followed.
const FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The path of the first directory below the open root `root`, named `path`, that lies on another
/// device than the root: a mount point below the root. `None` where every directory below the root
/// is on its device. A name that is a link or a file when the walk opens it is passed over, and so
/// is a name that is gone.
///
/// # Errors
///
/// A directory that does not open, list or read, and a tree of more than 1,000,000 directories or
/// deeper than 512 levels: the walk cannot tell what lies below it.
// The setup check of a restore walks the roots off Linux. Until it lands, only the tests do.
#[allow(dead_code)]
pub(in crate::backup) fn mount_below(
    root: BorrowedFd<'_>,
    path: &Path,
) -> std::io::Result<Option<PathBuf>> {
    let device = rustix::fs::fstat(root)?.st_dev;
    let held: OwnedFd = rustix::fs::openat(root, ".", FLAGS, Mode::empty())?;
    let listing = Dir::read_from(&held)?;
    let mut stack: Vec<(OwnedFd, Dir, PathBuf)> = vec![(held, listing, path.to_path_buf())];
    let mut read = 0;
    while let Some((held, listing, at)) = stack.last_mut() {
        let Some(entry) = listing.next() else {
            stack.pop();
            continue;
        };
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if !matches!(entry.file_type(), FileType::Directory | FileType::Unknown) {
            continue;
        }
        let child_path = at.join(OsStr::from_bytes(name.to_bytes()));
        let child = match rustix::fs::openat(&*held, name, FLAGS, Mode::empty()) {
            Ok(child) => child,
            Err(Errno::NOTDIR | Errno::LOOP | Errno::NOENT) => continue,
            Err(errno) => return Err(errno.into()),
        };
        if rustix::fs::fstat(&child)?.st_dev != device {
            return Ok(Some(child_path));
        }
        read += 1;
        if read > MOST_DIRECTORIES || stack.len() >= MOST_DEPTH {
            return Err(std::io::Error::other(
                "the root holds more directories than the check reads",
            ));
        }
        let listing = Dir::read_from(&child)?;
        stack.push((child, listing, child_path));
    }
    Ok(None)
}
