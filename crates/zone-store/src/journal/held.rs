//! The read of a journal file of the state root by a check that must answer whatever stands at its
//! place, such as a restore, which holds the claim of the state root while it reads.
//!
//! Each read opens the state root by its path, as the server opens it, so a link at the path of the
//! state root is followed, and two reads can meet two roots where the path moved between them.
//! Each step below the root opens relative to the directory above it, with `O_NOFOLLOW`: `zones`,
//! the directory of the zone and the journal. So a link at any of them is refused, rather than
//! followed to a file that is not the journal of this node.
//!
//! The journal is looked at before it opens, with no link followed, and anything but a regular
//! file is refused unopened: a named pipe, a socket or a device. It then opens with `O_NONBLOCK`
//! too, so a pipe swapped in after the look answers at once, rather than wait for a writer that
//! never comes, and its descriptor must be the regular file of the look. So a device opens only
//! where it was swapped in between the look and the open. A hard link reads its target, which is
//! that file under a second name.

use std::path::{Path, PathBuf};

use zone::ZoneId;

use super::FILE;

/// Why a journal file of the state root, or a directory on the way to it, was not read. Each names
/// its path, and its words are what an operator reads in a refusal.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A symbolic link is where the journal belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: a journal is a file that this server \
         writes in its place"
    )]
    Link(PathBuf),
    /// Something that is not a regular file is where the journal belongs.
    #[error(
        "{0} is not a regular file, such as a named pipe, a socket or a device, so it is not read"
    )]
    NotRegular(PathBuf),
    /// A symbolic link is where `zones` or the directory of a zone belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: it must be a directory of the state root"
    )]
    DirectoryLink(PathBuf),
    /// Something that is not a directory is where a directory belongs.
    #[error("{0} is not a directory")]
    NotDirectory(PathBuf),
    /// The journal was replaced between the look and the open, or it grew while it was read.
    #[error("{0} changed while it was read: it was replaced, or it grew")]
    Changed(PathBuf),
    /// The journal holds `length` octets, more than the memory of this process can take at once.
    #[error("{path} holds {length} bytes, more than this process can hold in its memory")]
    NoRoom { path: PathBuf, length: u64 },
    /// Any other failure of the file system, such as a permission that the process lacks.
    #[error("{path} cannot be read: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl Unread {
    /// What an operator does about the place, in words that follow the refusal.
    pub fn way_out(&self) -> &'static str {
        match self {
            Self::Link(_) | Self::NotRegular(_) => {
                "Put the journal file itself in that place. Where what stands there is no journal \
                 of this node, move it away"
            }
            Self::DirectoryLink(_) | Self::NotDirectory(_) => {
                "That place must be a directory of the state root: put the directory itself there"
            }
            Self::Changed(_) => "Make sure nothing writes that place",
            Self::NoRoom { .. } => {
                "Free memory for the server, or move the file away where it is no journal of this \
                 node"
            }
            Self::Io { .. } => {
                "Run it as the user of the server, or fix the permissions of that place"
            }
        }
    }
}

/// The octets of the journal file of zone `zone` under the state root `state_root`, all of them, or
/// `None` where nothing stands at its place: no state root, no `zones`, no directory of the zone,
/// or no journal in it. A journal has no bound of its own, so neither has this read: it takes the
/// length that the descriptor gives, and refuses a file that grew past it.
///
/// # Errors
///
/// A link at `zones`, at the directory of the zone or at the journal; something that is not a
/// directory where one belongs; a journal that is not a regular file, that changed while it was
/// read, or that the memory cannot hold; and a read that fails.
pub fn read(state_root: &Path, zone: &ZoneId) -> Result<Option<Vec<u8>>, Unread> {
    os::read(state_root, zone)
}

/// The ids of the zones that `zones` of the state root `state_root` holds an entry for, of any
/// kind, read through `zones` held open. A name that is not the id of a zone is passed over. None
/// where there is no state root or no `zones`.
///
/// # Errors
///
/// A link at `zones`, something that is not a directory there, and a listing that fails.
pub fn zones(state_root: &Path) -> Result<Vec<ZoneId>, Unread> {
    os::zones(state_root)
}

/// The path of the journal of `zone` under `state_root`, for the words of an error.
fn journal_path(state_root: &Path, zone: &ZoneId) -> PathBuf {
    state_root
        .join(crate::zones::DIR)
        .join(zone.as_str())
        .join(FILE)
}

/// The octets of `file`, whose descriptor gives `length`. The buffer is made for that length at
/// once, and one octet more is read, so a file that grew after its length was looked at is refused
/// rather than read without an end. A buffer that the memory cannot hold is a refusal of its own,
/// not an abort.
fn whole(file: std::fs::File, path: &Path, length: u64) -> Result<Vec<u8>, Unread> {
    use std::io::Read as _;
    let no_room = || Unread::NoRoom {
        path: path.to_path_buf(),
        length,
    };
    let room = length
        .checked_add(1)
        .and_then(|room| usize::try_from(room).ok())
        .ok_or_else(no_room)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(room).map_err(|_| no_room())?;
    file.take(length.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| Unread::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > length {
        return Err(Unread::Changed(path.to_path_buf()));
    }
    Ok(bytes)
}

/// The seam of a test between the look at a journal and its open, where a test swaps the file.
mod hooks {
    #[cfg(test)]
    thread_local! {
        /// What a test of this thread does between the look at a journal and its open.
        pub(super) static LOOKED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The look at a journal is done, and its open comes next.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn looked() {
        #[cfg(test)]
        LOOKED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}

#[cfg(unix)]
mod os {
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use zone::ZoneId;

    use super::{FILE, Unread, journal_path, whole};

    /// A directory below the state root: never through a link.
    const BELOW: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    /// The journal: never through a link, and with no wait on a named pipe.
    const JOURNAL: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY)
        .union(OFlags::CLOEXEC);

    /// The state root, by its path. `None` where it is not there.
    fn root(state_root: &Path) -> Result<Option<OwnedFd>, Unread> {
        // Taken apart and put together, so a trailing `/` is no step of its own.
        let normal: PathBuf = state_root.components().collect();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        match rustix::fs::open(&normal, flags, Mode::empty()) {
            Ok(held) => Ok(Some(held)),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::NOTDIR) => Err(Unread::NotDirectory(normal)),
            Err(errno) => Err(io(normal, errno)),
        }
    }

    /// The directory `name` in `above`, never through a link. `None` where it is not there.
    fn below(above: &OwnedFd, name: &str, shown: PathBuf) -> Result<Option<OwnedFd>, Unread> {
        match rustix::fs::openat(above, name, BELOW, Mode::empty()) {
            Ok(held) => Ok(Some(held)),
            Err(Errno::NOENT) => Ok(None),
            // A link with `O_NOFOLLOW` and `O_DIRECTORY` gives `ELOOP`, `ENOTDIR`, `EMLINK` or
            // `EFTYPE`, by platform, and a file that is not a directory gives `ENOTDIR`: a look that
            // follows nothing says what stands there, whatever the error.
            Err(errno) => match kind(above, name) {
                Some((FileType::Symlink, _)) => Err(Unread::DirectoryLink(shown)),
                Some((FileType::Directory, _)) | None => Err(io(shown, errno)),
                Some(_) => Err(Unread::NotDirectory(shown)),
            },
        }
    }

    /// What `name` in `above` is, with no link followed, and its device and inode, where a look
    /// can say.
    fn kind(above: &OwnedFd, name: &str) -> Option<(FileType, (u64, u64))> {
        rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .map(|stat| (FileType::from_raw_mode(stat.st_mode), id(&stat)))
    }

    /// The device and the inode, which name one file while it is held.
    // The types of `st_dev` and `st_ino` differ between the backends of rustix.
    #[allow(clippy::unnecessary_cast)]
    fn id(stat: &rustix::fs::Stat) -> (u64, u64) {
        (stat.st_dev as u64, stat.st_ino as u64)
    }

    pub(super) fn read(state_root: &Path, zone: &ZoneId) -> Result<Option<Vec<u8>>, Unread> {
        let zones_path = state_root.join(crate::zones::DIR);
        let zone_path = zones_path.join(zone.as_str());
        let path = journal_path(state_root, zone);
        let Some(root) = root(state_root)? else {
            return Ok(None);
        };
        let Some(zones) = below(&root, crate::zones::DIR, zones_path)? else {
            return Ok(None);
        };
        let Some(directory) = below(&zones, zone.as_str(), zone_path)? else {
            return Ok(None);
        };
        // The look first, so that nothing but a regular file is opened at all.
        let looked = match rustix::fs::statat(&directory, FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(io(path, errno)),
        };
        match FileType::from_raw_mode(looked.st_mode) {
            FileType::RegularFile => {}
            FileType::Symlink => return Err(Unread::Link(path)),
            _ => return Err(Unread::NotRegular(path)),
        }
        super::hooks::looked();
        let held = match rustix::fs::openat(&directory, FILE, JOURNAL, Mode::empty()) {
            Ok(held) => held,
            // Gone between the look and the open.
            Err(Errno::NOENT) => return Err(Unread::Changed(path)),
            // A link gives `ELOOP` on Linux and other errors elsewhere, and a socket gives
            // `ENXIO`: a second look says what was swapped in.
            Err(errno) => {
                return Err(match kind(&directory, FILE) {
                    Some((FileType::Symlink, _)) => Unread::Link(path),
                    Some((FileType::RegularFile, _)) | None => io(path, errno),
                    Some(_) => Unread::NotRegular(path),
                });
            }
        };
        let stat = rustix::fs::fstat(held.as_fd()).map_err(|errno| io(path.clone(), errno))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(Unread::NotRegular(path));
        }
        if id(&stat) != id(&looked) {
            return Err(Unread::Changed(path));
        }
        let length = u64::try_from(stat.st_size).unwrap_or(0);
        whole(std::fs::File::from(held), &path, length).map(Some)
    }

    pub(super) fn zones(state_root: &Path) -> Result<Vec<ZoneId>, Unread> {
        let zones_path = state_root.join(crate::zones::DIR);
        let Some(root) = root(state_root)? else {
            return Ok(Vec::new());
        };
        let Some(zones) = below(&root, crate::zones::DIR, zones_path.clone())? else {
            return Ok(Vec::new());
        };
        let listing =
            rustix::fs::Dir::read_from(&zones).map_err(|errno| io(zones_path.clone(), errno))?;
        let mut ids = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|errno| io(zones_path.clone(), errno))?;
            if let Some(id) = entry
                .file_name()
                .to_str()
                .ok()
                .and_then(|name| ZoneId::new(name).ok())
            {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn io(path: PathBuf, errno: Errno) -> Unread {
        Unread::Io {
            path,
            source: std::io::Error::from(errno),
        }
    }
}

/// The same, on a platform without `openat`: each step is looked at by its path and then opened,
/// which leaves the race between the two. The server is built for Unix, and this says so.
#[cfg(not(unix))]
mod os {
    use std::path::{Path, PathBuf};

    use zone::ZoneId;

    use super::{Unread, journal_path, whole};

    /// Whether a directory stands at `path`: `None` where nothing does.
    fn directory(path: PathBuf) -> Result<Option<PathBuf>, Unread> {
        match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => Err(Unread::DirectoryLink(path)),
            Ok(found) if found.is_dir() => Ok(Some(path)),
            Ok(_) => Err(Unread::NotDirectory(path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Unread::Io { path, source }),
        }
    }

    pub(super) fn read(state_root: &Path, zone: &ZoneId) -> Result<Option<Vec<u8>>, Unread> {
        let zones = state_root.join(crate::zones::DIR);
        if !state_root.is_dir()
            || directory(zones.clone())?.is_none()
            || directory(zones.join(zone.as_str()))?.is_none()
        {
            return Ok(None);
        }
        let path = journal_path(state_root, zone);
        let length = match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => return Err(Unread::Link(path)),
            Ok(found) if !found.is_file() => return Err(Unread::NotRegular(path)),
            Ok(found) => found.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Unread::Io { path, source }),
        };
        let file = std::fs::File::open(&path).map_err(|source| Unread::Io {
            path: path.clone(),
            source,
        })?;
        whole(file, &path, length).map(Some)
    }

    pub(super) fn zones(state_root: &Path) -> Result<Vec<ZoneId>, Unread> {
        let Some(zones) = directory(state_root.join(crate::zones::DIR))? else {
            return Ok(Vec::new());
        };
        let listing = std::fs::read_dir(&zones).map_err(|source| Unread::Io {
            path: zones.clone(),
            source,
        })?;
        let mut ids = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|source| Unread::Io {
                path: zones.clone(),
                source,
            })?;
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|name| ZoneId::new(name).ok())
            {
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests;
