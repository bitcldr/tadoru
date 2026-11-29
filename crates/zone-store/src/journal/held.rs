//! The read of a journal file of the state root by a check that must answer whatever stands at its
//! place, such as a restore, which holds the claim of the state root while it reads.
//!
//! The path of the state root is resolved once, as the server resolves it. Each step below it opens
//! relative to the directory above it, with `O_NOFOLLOW`: `zones`, the directory of the zone and
//! the journal. So a link at any of them is refused, rather than followed to a file that is not the
//! journal of this node. The journal opens with `O_NONBLOCK` too, so a named pipe answers at once,
//! rather than wait for a writer that never comes. It is judged by its descriptor: only a regular
//! file is read, and at most [`LONGEST`] octets of it.
//!
//! The open of a device node can still act before the descriptor says what it is, as any open of
//! one can, and a journal is never a device. A hard link reads its target, which is that file
//! under a second name.

use std::path::{Path, PathBuf};

use zone::ZoneId;

use super::FILE;

/// The most octets of a journal file that [`read`] takes: twice the largest frame that the writer
/// of a journal writes. A file past it is refused, rather than read into memory, so that a check
/// never takes the memory of a file without an end. The writer of a journal writes no frame of
/// more than half of it.
pub const LONGEST: u64 = 2 * zone::journal::MAX_FRAME as u64;

/// Why a journal file of the state root, or a directory on the way to it, was not read. Each names
/// its path, and its words are what an operator reads in a refusal.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A symbolic link is where a directory of the state root or the journal belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: a journal is a file that this server \
         writes in its place"
    )]
    Link(PathBuf),
    /// Something that is not a directory is where a directory belongs.
    #[error("{0} is not a directory")]
    NotDirectory(PathBuf),
    /// Something that is not a regular file is where the journal belongs.
    #[error(
        "{0} is not a regular file, such as a named pipe, a socket or a device, so it is not read"
    )]
    NotRegular(PathBuf),
    /// The file holds more than `longest` octets.
    #[error("{path} holds more than {longest} bytes, the most that is read of a journal")]
    TooLarge { path: PathBuf, longest: u64 },
    /// Any other failure of the file system.
    #[error("{path} cannot be read: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// The octets of the journal file of zone `zone` under the state root `state_root`, at most
/// [`LONGEST`] of them, or `None` where nothing stands at its place: no state root, no `zones`, no
/// directory of the zone, or no journal in it.
///
/// # Errors
///
/// A link at `zones`, at the directory of the zone or at the journal; something that is not a
/// directory where one belongs; a journal that is not a regular file, or that holds more than
/// [`LONGEST`] octets; and a read that fails.
pub fn read(state_root: &Path, zone: &ZoneId) -> Result<Option<Vec<u8>>, Unread> {
    read_within(state_root, zone, LONGEST)
}

/// The ids of the zones that `zones` of the state root `state_root` holds an entry for, of any
/// kind, read through the state root held open. A name that is not the id of a zone is passed
/// over. None where there is no state root or no `zones`.
///
/// # Errors
///
/// A link at `zones`, something that is not a directory there, and a listing that fails.
pub fn zones(state_root: &Path) -> Result<Vec<ZoneId>, Unread> {
    os::zones(state_root)
}

/// [`read`], with a bound of `longest` octets.
fn read_within(state_root: &Path, zone: &ZoneId, longest: u64) -> Result<Option<Vec<u8>>, Unread> {
    os::read(state_root, zone, longest)
}

/// The path of the journal of `zone` under `state_root`, for the words of an error.
fn journal_path(state_root: &Path, zone: &ZoneId) -> PathBuf {
    state_root
        .join(crate::zones::DIR)
        .join(zone.as_str())
        .join(FILE)
}

/// The octets of `file`, refused past `longest` rather than read past it. One octet more than the
/// bound is read, so a file of exactly `longest` octets reads, and one that grew after its length
/// was looked at is refused too.
fn bounded(file: std::fs::File, path: &Path, longest: u64) -> Result<Vec<u8>, Unread> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(longest.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| Unread::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > longest {
        return Err(Unread::TooLarge {
            path: path.to_path_buf(),
            longest,
        });
    }
    Ok(bytes)
}

#[cfg(unix)]
mod os {
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use zone::ZoneId;

    use super::{FILE, Unread, bounded, journal_path};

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

    /// The state root, by its path, resolved once. `None` where it is not there.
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
            // A link with `O_NOFOLLOW` and `O_DIRECTORY` gives one of these two, by platform, and
            // so does a file that is not a directory: a look that follows nothing tells them apart.
            Err(Errno::LOOP | Errno::NOTDIR) => match kind(above, name) {
                Some(FileType::Symlink) => Err(Unread::Link(shown)),
                _ => Err(Unread::NotDirectory(shown)),
            },
            Err(errno) => Err(io(shown, errno)),
        }
    }

    /// What `name` in `above` is, with no link followed, where a look can say.
    fn kind(above: &OwnedFd, name: &str) -> Option<FileType> {
        rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
    }

    pub(super) fn read(
        state_root: &Path,
        zone: &ZoneId,
        longest: u64,
    ) -> Result<Option<Vec<u8>>, Unread> {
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
        let held = match rustix::fs::openat(&directory, FILE, JOURNAL, Mode::empty()) {
            Ok(held) => held,
            Err(Errno::NOENT) => return Ok(None),
            // A link gives `ELOOP` on Linux and other errors elsewhere, and a socket gives
            // `ENXIO`: a look that follows nothing says what stands there.
            Err(errno) => {
                return Err(match kind(&directory, FILE) {
                    Some(FileType::Symlink) => Unread::Link(path),
                    Some(FileType::RegularFile) | None => io(path, errno),
                    Some(_) => Unread::NotRegular(path),
                });
            }
        };
        let stat = rustix::fs::fstat(held.as_fd()).map_err(|errno| io(path.clone(), errno))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(Unread::NotRegular(path));
        }
        if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > longest {
            return Err(Unread::TooLarge { path, longest });
        }
        bounded(std::fs::File::from(held), &path, longest).map(Some)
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

    use super::{Unread, bounded, journal_path};

    /// Whether a directory stands at `path`: `None` where nothing does.
    fn directory(path: PathBuf) -> Result<Option<PathBuf>, Unread> {
        match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => Err(Unread::Link(path)),
            Ok(found) if found.is_dir() => Ok(Some(path)),
            Ok(_) => Err(Unread::NotDirectory(path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Unread::Io { path, source }),
        }
    }

    pub(super) fn read(
        state_root: &Path,
        zone: &ZoneId,
        longest: u64,
    ) -> Result<Option<Vec<u8>>, Unread> {
        let zones = state_root.join(crate::zones::DIR);
        if !state_root.is_dir()
            || directory(zones.clone())?.is_none()
            || directory(zones.join(zone.as_str()))?.is_none()
        {
            return Ok(None);
        }
        let path = journal_path(state_root, zone);
        match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => return Err(Unread::Link(path)),
            Ok(found) if !found.is_file() => return Err(Unread::NotRegular(path)),
            Ok(found) if found.len() > longest => return Err(Unread::TooLarge { path, longest }),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Unread::Io { path, source }),
        }
        let file = std::fs::File::open(&path).map_err(|source| Unread::Io {
            path: path.clone(),
            source,
        })?;
        bounded(file, &path, longest).map(Some)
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
