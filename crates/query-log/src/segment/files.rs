//! The reads of the folders and the segments of the log, which change nothing.
//!
//! A read walks each path one name at a time from the root of the tree and never follows a
//! symbolic link, as the durable layer does for its writes. Each folder that it opens must belong
//! to the user of the server and give no write to its group or others, and each file must be a
//! regular file, which it opens with no wait so a FIFO cannot hold it.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::durable::{DurableError, Step, Tree, Untrusted};

/// What an entry of a folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Folder,
    File,
    /// A symbolic link, a FIFO, a socket or a device: never read.
    Other,
}

pub(super) fn failed(path: PathBuf, step: Step) -> impl FnOnce(Errno) -> DurableError {
    move |errno| DurableError::Failed {
        path,
        step,
        source: io::Error::from(errno),
    }
}

/// Why `stat` is no folder that a read trusts, if it is not.
fn untrusted(stat: &rustix::fs::Stat) -> Option<Untrusted> {
    #[allow(
        clippy::useless_conversion,
        reason = "the type of the mode differs by platform"
    )]
    let mode = u32::from(stat.st_mode);
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Some(Untrusted::NotAFolder);
    }
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Some(Untrusted::Owner(stat.st_uid));
    }
    (mode & 0o022 != 0).then_some(Untrusted::Open(mode & 0o7777))
}

/// Open the folder `name` in `parent`, at `path`, never through a symbolic link, and check it.
/// `None` where it is missing.
fn folder(
    parent: Option<BorrowedFd<'_>>,
    name: &str,
    path: PathBuf,
) -> Result<Option<OwnedFd>, DurableError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let opened = match parent {
        Some(parent) => rustix::fs::openat(parent, name, flags, Mode::empty()),
        None => rustix::fs::open(&path, flags, Mode::empty()),
    };
    let opened = match opened {
        Ok(opened) => opened,
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(failed(path, Step::Open)(errno)),
    };
    let stat = rustix::fs::fstat(&opened).map_err(failed(path.clone(), Step::Stat))?;
    match untrusted(&stat) {
        Some(why) => Err(DurableError::Untrusted { path, why }),
        None => Ok(Some(opened)),
    }
}

/// The folder at `path` below the root of `tree`, opened and checked. `None` where it, or a folder
/// above it, is missing.
pub(super) fn walk(tree: &Tree, path: &str) -> Result<Option<OwnedFd>, DurableError> {
    let Some(mut at) = folder(None, "", tree.path().to_path_buf())? else {
        return Ok(None);
    };
    let mut here = tree.path().to_path_buf();
    for name in path.split('/').filter(|name| !name.is_empty()) {
        here = here.join(name);
        match folder(Some(at.as_fd()), name, here.clone())? {
            Some(below) => at = below,
            None => return Ok(None),
        }
    }
    Ok(Some(at))
}

/// The entries of the folder at `path` below the root of `tree`, by their names, with what each
/// is, never through a symbolic link. Empty where the folder is missing. A name that is not UTF-8
/// is given lossy, as another entry, so no read ever takes it.
pub(crate) fn list(tree: &Tree, path: &str) -> Result<Vec<(String, Entry)>, DurableError> {
    let Some(at) = walk(tree, path)? else {
        return Ok(Vec::new());
    };
    let here = tree.path().join(path);
    let copy = at.try_clone().map_err(|error| DurableError::Failed {
        path: here.clone(),
        step: Step::Open,
        source: error,
    })?;
    let listed = rustix::fs::Dir::new(copy).map_err(failed(here.clone(), Step::Open))?;
    let mut entries = Vec::new();
    for entry in listed {
        let entry = entry.map_err(failed(here.clone(), Step::Open))?;
        let raw = entry.file_name();
        if raw.to_bytes() == b"." || raw.to_bytes() == b".." {
            continue;
        }
        let Ok(name) = raw.to_str() else {
            entries.push((raw.to_string_lossy().into_owned(), Entry::Other));
            continue;
        };
        let kind = match rustix::fs::statat(&at, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => Entry::Folder,
                FileType::RegularFile => Entry::File,
                _ => Entry::Other,
            },
            Err(Errno::NOENT) => continue,
            Err(errno) => return Err(failed(here.join(name), Step::Stat)(errno)),
        };
        entries.push((name.to_owned(), kind));
    }
    Ok(entries)
}
