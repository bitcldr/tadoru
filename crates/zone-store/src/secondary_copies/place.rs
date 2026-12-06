//! The directory of a zone under the state root, held open, and the reads and the writes of a
//! secondary in it.
//!
//! The state root opens by its path, as the server opens it. Each step below it opens relative to
//! the directory above it with `O_NOFOLLOW`: `zones`, then the directory of the zone. So a link at
//! either is refused, rather than followed to a directory that is not this node's own. Each file
//! then opens, renames and goes relative to that directory, held for the whole of a write, so the
//! temporary file and its rename meet in one directory.
//!
//! A read looks at the file first, with no link followed, and refuses anything but a regular file
//! unopened: a link, a named pipe, a socket or a device. It then opens with `O_NONBLOCK` too, so a
//! pipe swapped in after the look answers at once rather than wait for a writer, and its descriptor
//! must be the regular file of the look. A temporary file opens with `O_CREAT | O_EXCL` and
//! `O_NOFOLLOW`, so it never writes through a link that stands at its name.
//!
//! The primitives here know no file of a secondary: [`super`] names the files and their order.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use zone::ZoneId;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// Why a file of a secondary, or a directory on the way to it, was not read or written. Each names
/// its path, and its words are what an operator reads.
#[derive(Debug, thiserror::Error)]
pub enum PlaceError {
    /// A symbolic link where the file belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: the files of a secondary are files that \
         this server writes in their place"
    )]
    Link(PathBuf),
    /// Something that is not a regular file where the file belongs.
    #[error(
        "{0} is not a regular file, such as a named pipe, a socket or a device, so it is not read"
    )]
    NotRegular(PathBuf),
    /// A directory where the file belongs.
    #[error("{0} is a directory, where a file of a secondary belongs")]
    Directory(PathBuf),
    /// A symbolic link where `zones` or the directory of a zone belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: it must be a directory of the state root"
    )]
    DirectoryLink(PathBuf),
    /// Something that is not a directory where a directory belongs.
    #[error("{0} is not a directory")]
    NotDirectory(PathBuf),
    /// The file was replaced between the look and the open, or grew while it was read.
    #[error("{0} changed while it was read: it was replaced, or it grew")]
    Changed(PathBuf),
    /// The file holds more octets than such a file can.
    #[error("{path} holds {length} bytes, and such a file holds at most {limit}")]
    TooLarge {
        path: PathBuf,
        length: u64,
        limit: u64,
    },
    /// The file holds `length` octets, more than the memory of this process can take at once.
    #[error("{path} holds {length} bytes, more than this process can hold in its memory")]
    NoRoom { path: PathBuf, length: u64 },
    /// Any other failure of the file system, such as a full disk or a permission that the
    /// process lacks.
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// A directory below the state root: never through a link.
const BELOW: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A file that is read: never through a link, and with no wait on a named pipe.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// A temporary file: a new file alone, never through a link.
const TEMPORARY: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The flags of a write into a temporary file that stands: it creates and truncates nothing,
/// follows no link and waits on no named pipe.
const OVERWRITE: OFlags = OFlags::WRONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// The mode of a file that this module writes. A copy is no secret: it is what the primary serves.
const FILE_MODE: Mode = Mode::RUSR
    .union(Mode::WUSR)
    .union(Mode::RGRP)
    .union(Mode::ROTH);

/// The mode of a directory that this module makes: the mode of every directory of the crate, as
/// flags, because the width of a raw mode differs by platform.
const DIRECTORY_MODE: Mode = Mode::RWXU.union(Mode::RGRP).union(Mode::XGRP);

/// A directory under the state root, held open, with its path for the words of an error.
#[derive(Debug)]
pub(super) struct Directory {
    held: OwnedFd,
    path: PathBuf,
}

/// The state root, by its path. `None` where it is not there.
fn root(state_root: &Path) -> Result<Option<Directory>, PlaceError> {
    // Taken apart and put together, so a trailing `/` is no step of its own.
    let path: PathBuf = state_root.components().collect();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    match rustix::fs::open(&path, flags, Mode::empty()) {
        Ok(held) => Ok(Some(Directory { held, path })),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::NOTDIR) => Err(PlaceError::NotDirectory(path)),
        Err(errno) => Err(io(path, errno)),
    }
}

/// The directory `zones` under the state root, or `None` where it or the state root is not there.
pub(super) fn zones(state_root: &Path) -> Result<Option<Directory>, PlaceError> {
    match root(state_root)? {
        None => Ok(None),
        Some(root) => root.below(crate::zones::DIR),
    }
}

/// The directory of the zone `id`, or `None` where it, `zones` or the state root is not there.
pub(super) fn zone(state_root: &Path, id: &ZoneId) -> Result<Option<Directory>, PlaceError> {
    match zones(state_root)? {
        None => Ok(None),
        Some(zones) => zones.below(id.as_str()),
    }
}

/// The directory of the zone `id`, with `zones` and the directory of the zone made where they are
/// missing, each with a sync of the directory that holds it, so a crash after a write keeps the
/// name of each. The state root must be there.
pub(super) fn made_zone(state_root: &Path, id: &ZoneId) -> Result<Directory, PlaceError> {
    let root = root(state_root)?.ok_or_else(|| io(state_root.to_path_buf(), Errno::NOENT))?;
    root.made_below(crate::zones::DIR)?.made_below(id.as_str())
}

impl Directory {
    /// The path of `name` in this directory, for the words of an error.
    pub(super) fn path_of(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The directory `name` in this one, never through a link. `None` where it is not there.
    fn below(&self, name: &str) -> Result<Option<Self>, PlaceError> {
        let path = self.path_of(name);
        match rustix::fs::openat(&self.held, name, BELOW, Mode::empty()) {
            Ok(held) => Ok(Some(Self { held, path })),
            Err(Errno::NOENT) => Ok(None),
            // A link with `O_NOFOLLOW` and `O_DIRECTORY` gives `ELOOP` or `ENOTDIR` by platform,
            // and a file that is not a directory gives `ENOTDIR`: a look that follows nothing
            // says what stands there, whatever the error.
            Err(errno) => Err(match self.kind(name) {
                Some(FileType::Symlink) => PlaceError::DirectoryLink(path),
                Some(FileType::Directory) | None => io(path, errno),
                Some(_) => PlaceError::NotDirectory(path),
            }),
        }
    }

    /// The directory `name` in this one, made where it is missing, with a sync of this one.
    fn made_below(&self, name: &str) -> Result<Self, PlaceError> {
        match rustix::fs::mkdirat(&self.held, name, DIRECTORY_MODE) {
            Ok(()) => self.sync()?,
            Err(Errno::EXIST) => {}
            Err(errno) => return Err(io(self.path_of(name), errno)),
        }
        self.below(name)?
            .ok_or_else(|| PlaceError::Changed(self.path_of(name)))
    }

    /// Whether anything stands at `name` in this directory, a link included, where a look can say.
    pub(super) fn stands(&self, name: &str) -> bool {
        self.kind(name).is_some()
    }

    /// Whether a directory stands at `name` in this directory, with no link followed.
    pub(super) fn holds_directory(&self, name: &str) -> bool {
        self.kind(name) == Some(FileType::Directory)
    }

    /// What `name` is in this directory, with no link followed, where a look can say.
    fn kind(&self, name: &str) -> Option<FileType> {
        rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
    }

    /// The octets of the regular file `name`, at most `limit` of them, or `None` where nothing
    /// stands at its name.
    pub(super) fn read(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, PlaceError> {
        let path = self.path_of(name);
        // The look first, so that nothing but a regular file is opened at all.
        let looked = match rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(io(path, errno)),
        };
        match FileType::from_raw_mode(looked.st_mode) {
            FileType::RegularFile => {}
            FileType::Symlink => return Err(PlaceError::Link(path)),
            FileType::Directory => return Err(PlaceError::Directory(path)),
            _ => return Err(PlaceError::NotRegular(path)),
        }
        hooks::looked();
        let held = match rustix::fs::openat(&self.held, name, READ, Mode::empty()) {
            Ok(held) => held,
            // Gone between the look and the open.
            Err(Errno::NOENT) => return Err(PlaceError::Changed(path)),
            // A link gives `ELOOP` on Linux, and a socket gives `ENXIO`: a second look says what
            // was swapped in.
            Err(errno) => {
                return Err(match self.kind(name) {
                    Some(FileType::Symlink) => PlaceError::Link(path),
                    Some(FileType::RegularFile) | None => io(path, errno),
                    Some(_) => PlaceError::NotRegular(path),
                });
            }
        };
        let stat = rustix::fs::fstat(held.as_fd()).map_err(|errno| io(path.clone(), errno))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(PlaceError::NotRegular(path));
        }
        if id(&stat) != id(&looked) {
            return Err(PlaceError::Changed(path));
        }
        let length = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if length > limit {
            return Err(PlaceError::TooLarge {
                path,
                length,
                limit,
            });
        }
        hooks::opened();
        // Room for the length and one octet more at once, so a file that grew after its length was
        // looked at is refused rather than read without an end, and a length that the memory
        // cannot hold is a refusal of its own, not an abort.
        let no_room = || PlaceError::NoRoom {
            path: path.clone(),
            length,
        };
        let room = length
            .checked_add(1)
            .and_then(|room| usize::try_from(room).ok())
            .ok_or_else(no_room)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(room).map_err(|_| no_room())?;
        std::fs::File::from(held)
            .take(length.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|source| PlaceError::Io {
                path: path.clone(),
                source,
            })?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > length {
            return Err(PlaceError::Changed(path));
        }
        Ok(Some(bytes))
    }

    /// Write `bytes` into the new file `temporary` of this directory and sync it. A failure deletes
    /// what it made.
    pub(super) fn write_temporary(&self, temporary: &str, bytes: &[u8]) -> Result<(), PlaceError> {
        let path = self.path_of(temporary);
        let held = rustix::fs::openat(&self.held, temporary, TEMPORARY, FILE_MODE)
            .map_err(|errno| io(path.clone(), errno))?;
        let mut file = std::fs::File::from(held);
        let written = hooks::write(&path)
            .and_then(|()| file.write_all(bytes))
            .and_then(|()| file.sync_all());
        if let Err(source) = written {
            drop(file);
            self.remove(temporary).ok();
            return Err(PlaceError::Io { path, source });
        }
        Ok(())
    }

    /// Write `bytes` at `offset` of the temporary file `temporary` of this directory, which stands,
    /// and sync it. Only a regular file takes the write, and a write that would end past the end
    /// of the file is refused, so the file keeps its length.
    pub(super) fn overwrite(
        &self,
        temporary: &str,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), PlaceError> {
        use std::os::unix::fs::FileExt as _;
        let path = self.path_of(temporary);
        let held = rustix::fs::openat(&self.held, temporary, OVERWRITE, Mode::empty())
            .map_err(|errno| io(path.clone(), errno))?;
        let stat = rustix::fs::fstat(&held).map_err(|errno| io(path.clone(), errno))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(PlaceError::NotRegular(path));
        }
        let length = u64::try_from(stat.st_size).unwrap_or(0);
        let end = u64::try_from(bytes.len())
            .ok()
            .and_then(|count| offset.checked_add(count));
        if end.is_none_or(|end| end > length) {
            return Err(PlaceError::Io {
                path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "the write would run past the end of the file",
                ),
            });
        }
        let file = std::fs::File::from(held);
        hooks::write(&path)
            .and_then(|()| file.write_all_at(bytes, offset))
            .and_then(|()| file.sync_all())
            .map_err(|source| PlaceError::Io { path, source })
    }

    /// Rename `from` to `to` in this directory, over a file that stands at `to`, with no sync.
    pub(super) fn rename(&self, from: &str, to: &str) -> Result<(), PlaceError> {
        let path = self.path_of(to);
        hooks::rename(&path).map_err(|source| PlaceError::Io {
            path: path.clone(),
            source,
        })?;
        rustix::fs::renameat(&self.held, from, &self.held, to).map_err(|errno| io(path, errno))
    }

    /// Delete the file `name` from this directory, with no sync. Whether it was there. A directory
    /// at its name is [`PlaceError::Directory`], and stays.
    pub(super) fn remove(&self, name: &str) -> Result<bool, PlaceError> {
        match rustix::fs::unlinkat(&self.held, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(Errno::ISDIR | Errno::PERM) if self.kind(name) == Some(FileType::Directory) => {
                Err(PlaceError::Directory(self.path_of(name)))
            }
            Err(errno) => Err(io(self.path_of(name), errno)),
        }
    }

    /// Sync this directory, so the names that changed in it outlive a crash.
    pub(super) fn sync(&self) -> Result<(), PlaceError> {
        hooks::sync(&self.path).map_err(|source| PlaceError::Io {
            path: self.path.clone(),
            source,
        })?;
        rustix::fs::fsync(&self.held).map_err(|errno| io(self.path.clone(), errno))
    }

    /// The names that this directory holds, of any kind, but `.` and `..`, and but a name that is
    /// not UTF-8, which no name of this server is.
    pub(super) fn names(&self) -> Result<Vec<String>, PlaceError> {
        let listing =
            rustix::fs::Dir::read_from(&self.held).map_err(|errno| io(self.path.clone(), errno))?;
        let mut names = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|errno| io(self.path.clone(), errno))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name != "." && name != ".." {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
}

/// The device and the inode, which name one file while it is held.
// The types of `st_dev` and `st_ino` differ between the backends of rustix.
#[allow(clippy::unnecessary_cast)]
fn id(stat: &rustix::fs::Stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn io(path: PathBuf, errno: Errno) -> PlaceError {
    PlaceError::Io {
        path,
        source: std::io::Error::from(errno),
    }
}

/// The seams of the tests of this module and of its parent: a look that a file is swapped after,
/// an open that a file grows after, and a write, a rename or a sync of a directory that fails.
pub(super) mod hooks {
    use std::path::Path;

    #[cfg(test)]
    thread_local! {
        /// What a test of this thread does once, between the next look at a file and its open.
        pub(in super::super) static LOOKED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
        /// What a test of this thread does once, between the next look at the length of an open
        /// file and its read.
        pub(in super::super) static OPENED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
        /// The step that fails next on this thread.
        pub(in super::super) static FAIL: std::cell::RefCell<Option<Fail>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A step of a write that a test makes fail once.
    #[cfg(test)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super) enum Fail {
        Write,
        Rename,
        Sync,
    }

    #[cfg(test)]
    fn failing(step: Fail) -> std::io::Result<()> {
        FAIL.with(|fail| {
            let mut fail = fail.borrow_mut();
            match *fail == Some(step) {
                true => {
                    fail.take();
                    Err(std::io::Error::other(format!("{step:?} failed in a test")))
                }
                false => Ok(()),
            }
        })
    }

    /// The look at a file is done, and its open comes next.
    pub(super) fn looked() {
        #[cfg(test)]
        if let Some(mut hook) = LOOKED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// The length of an open file is known, and its read comes next.
    pub(super) fn opened() {
        #[cfg(test)]
        if let Some(mut hook) = OPENED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// The write of the temporary file `_path` comes next.
    pub(super) fn write(_path: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        failing(Fail::Write)?;
        Ok(())
    }

    /// The rename onto `_path` comes next.
    pub(super) fn rename(_path: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        failing(Fail::Rename)?;
        Ok(())
    }

    /// The sync of the directory `_path` comes next.
    pub(super) fn sync(_path: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        failing(Fail::Sync)?;
        Ok(())
    }
}
