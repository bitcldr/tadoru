//! The directory of a zone under the state root, held open, and the reads and the writes of the
//! files in it, for the copy of a secondary and for the signed version of a zone.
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
//! must be the regular file of the look. A caller can ask that the open of a file crosses no mount
//! ([`Mounts::Never`]). A temporary file opens with `O_CREAT | O_EXCL` and `O_NOFOLLOW`, so it
//! never writes through a link that stands at its name.
//!
//! The primitives here know no file of a store: [`crate::secondary_copies`] and
//! [`crate::signed_zones`] name the files and their order.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use zone::ZoneId;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// Why a file of a zone, or a directory on the way to it, was not read or written. Each names
/// its path, and its words are what an operator reads.
#[derive(Debug, thiserror::Error)]
pub enum PlaceError {
    /// A symbolic link where the file belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: the files of a zone under the state root are \
         files that this server writes in their place"
    )]
    Link(PathBuf),
    /// Something that is not a regular file where the file belongs.
    #[error(
        "{0} is not a regular file, such as a named pipe, a socket or a device, so it is not read"
    )]
    NotRegular(PathBuf),
    /// A directory where the file belongs.
    #[error("{0} is a directory, where a file of a zone belongs")]
    Directory(PathBuf),
    /// A symbolic link where `zones` or the directory of a zone belongs.
    #[error(
        "{0} is a symbolic link, which is not followed: it must be a directory of the state root"
    )]
    DirectoryLink(PathBuf),
    /// Something that is not a directory where a directory belongs.
    #[error("{0} is not a directory")]
    NotDirectory(PathBuf),
    /// A mount point where the directory of a zone or one of its files belongs, which a change of
    /// the files of a zone never crosses: the files beneath it can be those of another node.
    #[error(
        "{0} is a mount point, and a change of the files of a zone crosses no mount: the files \
         beneath it can be those of another node"
    )]
    MountPoint(PathBuf),
    /// A system with no `openat2`, or one whose filter of system calls refuses it, where the open
    /// needs `openat2` to cross no mount.
    #[error(
        "{0} is not opened, because the system has no openat2 (Linux 5.6 or later), or a filter of \
         system calls refuses it, and a change of the files of a zone there needs openat2 to cross \
         no mount, so nothing there changed"
    )]
    NoBeneath(PathBuf),
    /// A file system or a system with no rename that keeps a taken name, where one must be kept.
    #[error(
        "{0} is not written, because the system or the file system has no rename that keeps a \
         name that is taken (RENAME_NOREPLACE), so nothing there changed"
    )]
    NoExclusiveRename(PathBuf),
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

/// Whether the open of a file can cross a mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mounts {
    /// A mount at the name of the file is followed, as for the files of a secondary.
    Cross,
    /// A mount at the name of the file is [`PlaceError::MountPoint`], and a system with no
    /// `openat2` is [`PlaceError::NoBeneath`].
    Never,
}

/// The device and the inode of an open file, which name it while it is held.
pub(crate) type FileId = (u64, u64);

/// The body of a file is decoded next, for a test that counts them.
pub(crate) fn body_read() {
    hooks::body();
}

/// The state root, `zones` and the directory of one zone, each held open.
#[derive(Debug)]
pub(crate) struct Chain {
    root: Directory,
    zones: Directory,
    pub(crate) zone: Directory,
}

impl Chain {
    /// Sync the directory of the zone, then `zones`, then the state root: a rename in the zone
    /// is durable only once each name on the way to it is.
    pub(crate) fn sync(&self) -> Result<(), PlaceError> {
        self.zone.sync()?;
        self.zones.sync()?;
        self.root.sync()
    }
}

/// The chain of the zone `id`, or `None` where its directory, `zones` or the state root is not
/// there. The directory of the zone opens as [`Directory::beneath`] opens it.
pub(crate) fn chain(state_root: &Path, id: &ZoneId) -> Result<Option<Chain>, PlaceError> {
    let Some(root) = root(state_root)? else {
        return Ok(None);
    };
    let Some(zones) = root.below(crate::zones::DIR)? else {
        return Ok(None);
    };
    let Some(zone) = zones.beneath(id.as_str())? else {
        return Ok(None);
    };
    Ok(Some(Chain { root, zones, zone }))
}

/// The chain of the zone `id`, with `zones` and the directory of the zone made where they are
/// missing, each with a sync of the directory that holds it. The state root must be there.
pub(crate) fn chain_made(state_root: &Path, id: &ZoneId) -> Result<Chain, PlaceError> {
    let root = root(state_root)?.ok_or_else(|| io(state_root.to_path_buf(), Errno::NOENT))?;
    let zones = root.made_below(crate::zones::DIR)?;
    let name = id.as_str();
    zones.make(name)?;
    let zone = zones
        .beneath(name)?
        .ok_or_else(|| PlaceError::Changed(zones.path_of(name)))?;
    Ok(Chain { root, zones, zone })
}

/// Whether an open beneath the state root works here: a system with no `openat2` gives
/// [`PlaceError::NoBeneath`].
pub(crate) fn can_open_beneath(state_root: &Path) -> Result<(), PlaceError> {
    let root = root(state_root)?.ok_or_else(|| io(state_root.to_path_buf(), Errno::NOENT))?;
    root.beneath(".").map(drop)
}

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

/// The directory `zones` under the state root that `root` holds open, at `root_path` for the words
/// of an error, or `None` where it is not there. The root is not opened again by its path: its
/// descriptor is copied, so a path that names another directory now changes nothing here. `zones`
/// opens as [`zones`] opens it: with no link followed, and a mount there is the volume of the
/// operator.
pub(super) fn zones_under(
    root: std::os::fd::BorrowedFd<'_>,
    root_path: &Path,
) -> Result<Option<Directory>, PlaceError> {
    let path: PathBuf = root_path.components().collect();
    let held = root.try_clone_to_owned().map_err(|source| PlaceError::Io {
        path: path.clone(),
        source,
    })?;
    Directory { held, path }.below(crate::zones::DIR)
}

/// The directory of the zone `id`, for a change that deletes or replaces a file of a secondary
/// ([`zone_to_change`]). `None` where it, `zones` or the state root is not there, or where nothing
/// that `deletes` names stands in it.
pub(super) fn zone_for_delete(
    state_root: &Path,
    id: &ZoneId,
    deletes: impl Fn(&str) -> bool,
) -> Result<Option<Directory>, PlaceError> {
    match zones(state_root)? {
        None => Ok(None),
        Some(zones) => zone_to_change(&zones, id.as_str(), deletes),
    }
}

/// The directory of the zone `id` under `zones`, for a change that deletes or replaces a file of
/// a secondary: opened with no link followed and no mount crossed ([`Directory::beneath`]), since
/// a mount at the directory of a zone can hold the files of another node. Where that open meets a
/// mount, or a system with no `openat2`, a look by the plain open, which reads and changes
/// nothing, says whether a name that `deletes` names stands there. Where none stands, there is
/// nothing to delete, and it gives `None`. Else the refusal stands. `None` too where the directory
/// is not there.
pub(super) fn zone_to_change(
    zones: &Directory,
    id: &str,
    deletes: impl Fn(&str) -> bool,
) -> Result<Option<Directory>, PlaceError> {
    match zones.beneath(id) {
        Err(refused @ (PlaceError::MountPoint(_) | PlaceError::NoBeneath(_))) => {
            match zones.below(id)? {
                Some(look) if look.names()?.iter().any(|name| deletes(name)) => Err(refused),
                _ => Ok(None),
            }
        }
        opened => opened,
    }
}

/// The directory of the zone `id` under `zones` with the names in it that `listed` gives, for the
/// delete of a restore. It opens as [`zone_to_change`] opens it, and a refusal stands where there is
/// a name to delete. Where there is none, a mount gives `None`, as a delete never crossed it. With
/// no `openat2`, the directory of the plain open comes with no name, so the caller syncs it: a run
/// before, which had `openat2`, can have deleted there and stopped before its sync.
pub(super) fn zone_to_sweep(
    zones: &Directory,
    id: &str,
    listed: impl Fn(&Directory) -> Result<Vec<String>, PlaceError>,
) -> Result<Option<(Directory, Vec<String>)>, PlaceError> {
    let refused = match zones.beneath(id) {
        Err(refused @ (PlaceError::MountPoint(_) | PlaceError::NoBeneath(_))) => refused,
        opened => {
            return opened?
                .map(|directory| listed(&directory).map(|names| (directory, names)))
                .transpose();
        }
    };
    let Some(look) = zones.below(id)? else {
        return Ok(None);
    };
    match (listed(&look)?, &refused) {
        (names, PlaceError::NoBeneath(_)) if names.is_empty() => Ok(Some((look, names))),
        (names, _) if names.is_empty() => Ok(None),
        _ => Err(refused),
    }
}

/// The mount at the directory of the zone `id`, where one stands: an open beneath `zones` that
/// meets it, or on a system with no `openat2` a directory on another device than `zones`. `None`
/// where none is found, or where the directory, `zones` or the state root is not there.
pub(super) fn mount_at(state_root: &Path, id: &ZoneId) -> Result<Option<PathBuf>, PlaceError> {
    let Some(zones) = zones(state_root)? else {
        return Ok(None);
    };
    match zones.beneath(id.as_str()) {
        Err(PlaceError::MountPoint(path)) => Ok(Some(path)),
        Err(PlaceError::NoBeneath(_)) => {
            let Some(directory) = zones.below(id.as_str())? else {
                return Ok(None);
            };
            match directory.device()? == zones.device()? {
                true => Ok(None),
                false => Ok(Some(directory.path)),
            }
        }
        _ => Ok(None),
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
/// name of each. The state root must be there. The directory of the zone opens as
/// [`Directory::beneath`] opens it, since a write there can replace a file: a mount there is
/// refused. Where the system has no `openat2`, the write is refused, unless `first` names the
/// files of the store and none of them stands there: it then opens by the plain open, on the
/// device of `zones`, so the first copy of a zone is staged on any system, and nothing else.
pub(super) fn zone_to_write(
    state_root: &Path,
    id: &ZoneId,
    first: Option<fn(&str) -> bool>,
) -> Result<Directory, PlaceError> {
    let root = root(state_root)?.ok_or_else(|| io(state_root.to_path_buf(), Errno::NOENT))?;
    let zones = root.made_below(crate::zones::DIR)?;
    let name = id.as_str();
    zones.make(name)?;
    let changed = || PlaceError::Changed(zones.path_of(name));
    match zones.beneath(name) {
        Ok(opened) => opened.ok_or_else(changed),
        Err(refused @ PlaceError::NoBeneath(_)) => {
            let Some(stored) = first else {
                return Err(refused);
            };
            let directory = zones.below(name)?.ok_or_else(changed)?;
            if directory.names()?.iter().any(|name| stored(name)) {
                return Err(refused);
            }
            match directory.device()? == zones.device()? {
                true => Ok(directory),
                false => Err(PlaceError::MountPoint(directory.path)),
            }
        }
        Err(refused) => Err(refused),
    }
}

impl Directory {
    /// The path of `name` in this directory, for the words of an error.
    pub(super) fn path_of(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The directory `name` in this one, never through a link. `None` where it is not there.
    pub(super) fn below(&self, name: &str) -> Result<Option<Self>, PlaceError> {
        let path = self.path_of(name);
        match rustix::fs::openat(&self.held, hooks::found(name), BELOW, Mode::empty()) {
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

    /// The directory `name` in this one, never through a link and never across a mount, for a
    /// change: a bind mount of the directory of another node at a zone gives
    /// [`PlaceError::MountPoint`], so nothing of it goes. `None` where it is not there.
    pub(super) fn beneath(&self, name: &str) -> Result<Option<Self>, PlaceError> {
        let path = self.path_of(name);
        let opened = match hooks::beneath(name) {
            Some(errno) => Err(errno),
            None => open_beneath(&self.held, hooks::found(name)),
        };
        match opened {
            Ok(held) => Ok(Some(Self { held, path })),
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::XDEV) => Err(PlaceError::MountPoint(path)),
            Err(Errno::NOSYS | Errno::PERM) => Err(PlaceError::NoBeneath(path)),
            Err(errno) => Err(match self.kind(name) {
                Some(FileType::Symlink) => PlaceError::DirectoryLink(path),
                Some(FileType::Directory) | None => io(path, errno),
                Some(_) => PlaceError::NotDirectory(path),
            }),
        }
    }

    /// The directory `name` in this one, made where it is missing, with a sync of this one.
    fn made_below(&self, name: &str) -> Result<Self, PlaceError> {
        self.make(name)?;
        self.below(name)?
            .ok_or_else(|| PlaceError::Changed(self.path_of(name)))
    }

    /// Make the directory `name` in this one where it is missing, with a sync of this one.
    fn make(&self, name: &str) -> Result<(), PlaceError> {
        match rustix::fs::mkdirat(&self.held, name, DIRECTORY_MODE) {
            Ok(()) => self.sync(),
            Err(Errno::EXIST) => Ok(()),
            Err(errno) => Err(io(self.path_of(name), errno)),
        }
    }

    /// A second handle of this directory, for a write after the one that held it went.
    pub(super) fn try_clone(&self) -> Result<Self, PlaceError> {
        Ok(Self {
            held: self.held.try_clone().map_err(|source| PlaceError::Io {
                path: self.path.clone(),
                source,
            })?,
            path: self.path.clone(),
        })
    }

    /// What names this directory while it is held.
    pub(crate) fn identity(&self) -> Result<FileId, PlaceError> {
        rustix::fs::fstat(&self.held)
            .map(|stat| id(&stat))
            .map_err(|errno| io(self.path.clone(), errno))
    }

    /// The device of this directory.
    // The type of `st_dev` differs between the backends of rustix.
    #[allow(clippy::unnecessary_cast)]
    fn device(&self) -> Result<u64, PlaceError> {
        rustix::fs::fstat(&self.held)
            .map(|stat| stat.st_dev as u64)
            .map_err(|errno| io(self.path.clone(), errno))
    }

    /// Whether anything stands at `name` in this directory, a link included, where a look can say.
    pub(super) fn stands(&self, name: &str) -> bool {
        self.kind(name).is_some()
    }

    /// Whether a directory stands at `name` in this directory, with no link followed.
    pub(super) fn holds_directory(&self, name: &str) -> bool {
        self.kind(name) == Some(FileType::Directory)
    }

    /// What `name` is in this directory, with no link followed, or `None` where nothing stands
    /// there. The file system finds it, so a directory that folds case finds it in any spelling. A
    /// look that fails for another reason is an error: it does not say that nothing is there.
    pub(crate) fn look(&self, name: &str) -> Result<Option<FileType>, PlaceError> {
        let looked = match hooks::look(name) {
            Some(errno) => Err(errno),
            None => {
                let found = hooks::found(name);
                rustix::fs::statat(&self.held, found, AtFlags::SYMLINK_NOFOLLOW)
            }
        };
        match looked {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
            Err(Errno::NOENT) => Ok(None),
            Err(errno) => Err(io(self.path_of(name), errno)),
        }
    }

    /// What `name` is in this directory, with no link followed, where a look can say.
    fn kind(&self, name: &str) -> Option<FileType> {
        rustix::fs::statat(&self.held, hooks::found(name), AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
    }

    /// The octets of the regular file `name`, at most `limit` of them, or `None` where nothing
    /// stands at its name.
    pub(super) fn read(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, PlaceError> {
        let path = self.path_of(name);
        let Some((held, stat)) = self.open_regular(name, Mounts::Cross)? else {
            return Ok(None);
        };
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

    /// The first octets of the regular file `name`, at most `most` of them, whatever its length,
    /// or `None` where nothing stands at its name. It opens the file as [`Directory::read`] does,
    /// with no link followed and the file that it opened the file that it looked at.
    pub(super) fn read_prefix(&self, name: &str, most: u64) -> Result<Option<Vec<u8>>, PlaceError> {
        let path = self.path_of(name);
        let Some((held, _)) = self.open_regular(name, Mounts::Cross)? else {
            return Ok(None);
        };
        hooks::opened();
        let mut bytes = Vec::new();
        std::fs::File::from(held)
            .take(most)
            .read_to_end(&mut bytes)
            .map_err(|source| PlaceError::Io { path, source })?;
        Ok(Some(bytes))
    }

    /// The regular file `name` opened for reading, with its status, or `None` where nothing stands
    /// at its name: a look with no link followed, the open, and a second look at what it opened,
    /// which must be the regular file of the first.
    fn open_regular(
        &self,
        name: &str,
        mounts: Mounts,
    ) -> Result<Option<(rustix::fd::OwnedFd, rustix::fs::Stat)>, PlaceError> {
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
        let opened = match mounts {
            Mounts::Cross => rustix::fs::openat(&self.held, name, READ, Mode::empty()),
            Mounts::Never => match hooks::beneath(name) {
                Some(errno) => Err(errno),
                None => open_file_beneath(&self.held, name),
            },
        };
        let held = match opened {
            Ok(held) => held,
            Err(Errno::XDEV) if mounts == Mounts::Never => {
                return Err(PlaceError::MountPoint(path));
            }
            Err(Errno::NOSYS | Errno::PERM) if mounts == Mounts::Never => {
                return Err(PlaceError::NoBeneath(path));
            }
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
        Ok(Some((held, stat)))
    }

    /// The regular file `name`, opened with no mount crossed, with its length and what names it,
    /// or `None` where nothing stands at its name.
    pub(crate) fn open(&self, name: &str) -> Result<Option<(File, u64, FileId)>, PlaceError> {
        let Some((held, stat)) = self.open_regular(name, Mounts::Never)? else {
            return Ok(None);
        };
        hooks::opened();
        let length = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        Ok(Some((File::from(held), length, id(&stat))))
    }

    /// What names the regular file `name`, by its metadata alone, so it needs no right to read
    /// the file. A mount at the name is refused, as [`Directory::open`] refuses it.
    pub(crate) fn named(&self, name: &str) -> Result<FileId, PlaceError> {
        let path = self.path_of(name);
        let opened = match hooks::beneath(name) {
            Some(errno) => Err(errno),
            None => metadata_beneath(&self.held, name),
        };
        let stat = match opened {
            Ok(stat) => stat,
            Err(Errno::XDEV) => return Err(PlaceError::MountPoint(path)),
            Err(Errno::NOSYS | Errno::PERM) => return Err(PlaceError::NoBeneath(path)),
            Err(errno) => return Err(io(path, errno)),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(PlaceError::Changed(path));
        }
        hooks::opened();
        Ok(id(&stat))
    }

    /// Whether `name` still stands for the file that `file` names.
    pub(crate) fn still(&self, name: &str, file: FileId) -> bool {
        rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| id(&stat) == file)
    }

    /// Write `bytes` into the new file `temporary` of this directory and sync it. A failure deletes
    /// what it made.
    pub(super) fn write_temporary(&self, temporary: &str, bytes: &[u8]) -> Result<(), PlaceError> {
        self.write_temporary_by(temporary, |file| file.write_all(bytes))
    }

    /// Make the new file `temporary` of this directory, let `write` fill it, and sync it. A failure
    /// deletes what it made.
    pub(crate) fn write_temporary_by<T>(
        &self,
        temporary: &str,
        write: impl FnOnce(&mut File) -> std::io::Result<T>,
    ) -> Result<T, PlaceError> {
        self.temporary_by(temporary, write)
            .map(|(_, _, written)| written)
    }

    /// [`Directory::write_temporary_by`], and the file, open for writing, with what names it. A
    /// file whose identity does not read stays, empty, until the next start.
    pub(crate) fn temporary_by<T>(
        &self,
        temporary: &str,
        write: impl FnOnce(&mut File) -> std::io::Result<T>,
    ) -> Result<(File, FileId, T), PlaceError> {
        let path = self.path_of(temporary);
        let held = rustix::fs::openat(&self.held, temporary, TEMPORARY, FILE_MODE)
            .map_err(|errno| io(path.clone(), errno))?;
        let mut file = File::from(held);
        // Without its identity, a delete could take the file of another process. The name begins as
        // each temporary file of its store does, so the next start deletes it with the strays.
        let named = hooks::named().and_then(|()| file_id(&file));
        let written = named.and_then(|named| {
            let written = self.synced_by(temporary, &mut file, write);
            // The file is held here, so no other one has its identity.
            written
                .inspect_err(|_| self.remove_own(temporary, named))
                .map(|written| (named, written))
        });
        match written {
            Ok((named, written)) => Ok((file, named, written)),
            Err(source) => Err(PlaceError::Io { path, source }),
        }
    }

    /// Delete `name` from this directory where it still stands for the file `own`, which this
    /// process made and holds open. A file that another process put at the name stays.
    pub(crate) fn remove_own(&self, name: &str, own: FileId) {
        if self.still(name, own) {
            self.remove(name).ok();
        }
    }

    /// Let `write` change `file`, the file `name` of this directory, and sync it.
    pub(crate) fn synced_by<T>(
        &self,
        name: &str,
        file: &mut File,
        write: impl FnOnce(&mut File) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let path = self.path_of(name);
        hooks::write(&path)?;
        let written = write(file)?;
        hooks::file_sync(&path)?;
        file.sync_all()?;
        hooks::synced(&path);
        Ok(written)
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

    /// Give the file or the directory `from` the name `to`, where nothing is: `false` where the
    /// name is taken, and then nothing changed. There is no other way tried, so a system without
    /// such a rename gives [`PlaceError::NoExclusiveRename`].
    pub(crate) fn rename_new(&self, from: &str, to: &str) -> Result<bool, PlaceError> {
        let path = self.path_of(to);
        hooks::rename(&path).map_err(|source| PlaceError::Io {
            path: path.clone(),
            source,
        })?;
        let renamed = hooks::exclusive(|| self.kind(to).is_some())
            .and_then(|flags| rustix::fs::renameat_with(&self.held, from, &self.held, to, flags));
        match renamed {
            Ok(()) => Ok(true),
            Err(Errno::EXIST) => Ok(false),
            // Two of these are one number on Linux and two on macOS.
            Err(errno)
                if [
                    Errno::INVAL,
                    Errno::NOSYS,
                    Errno::NOTSUP,
                    Errno::OPNOTSUPP,
                    Errno::PERM,
                ]
                .contains(&errno) =>
            {
                Err(PlaceError::NoExclusiveRename(path))
            }
            Err(errno) => Err(io(path, errno)),
        }
    }

    /// Delete the file `name` from this directory, with no sync. Whether it was there. A directory
    /// at its name is [`PlaceError::Directory`], and stays.
    pub(super) fn remove(&self, name: &str) -> Result<bool, PlaceError> {
        match rustix::fs::unlinkat(&self.held, hooks::found(name), AtFlags::empty()) {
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
        file_io::sync::full(&self.held).map_err(|errno| io(self.path.clone(), errno))?;
        hooks::synced(&self.path);
        Ok(())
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

/// Open the directory `name` of `above` for reading, with no link followed and no mount crossed:
/// an entry that another mount covers gives `EXDEV`, and a system with no `openat2` gives
/// `ENOSYS`, or `EPERM` where a filter of system calls refuses it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(
        above,
        name,
        BELOW,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_XDEV | rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
}

/// Open the directory `name` of `above` for reading, with no link followed, and give `EXDEV` where
/// it is on another device than `above`. There is no `openat2` here, so a mount of a directory of
/// the same device is not told apart.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    let directory = rustix::fs::openat(above, name, BELOW, Mode::empty())?;
    if rustix::fs::fstat(&directory)?.st_dev != rustix::fs::fstat(above)?.st_dev {
        return Err(Errno::XDEV);
    }
    Ok(directory)
}

/// Open the regular file `name` of `above` for reading, with no link followed and no mount
/// crossed, with the errors of [`open_beneath`].
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_file_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(
        above,
        name,
        READ,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_XDEV | rustix::fs::ResolveFlags::NO_SYMLINKS,
    )
}

/// Open the regular file `name` of `above` for reading, with no link followed, and give `EXDEV`
/// where it is on another device than `above`.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_file_beneath(above: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    let file = rustix::fs::openat(above, name, READ, Mode::empty())?;
    if rustix::fs::fstat(&file)?.st_dev != rustix::fs::fstat(above)?.st_dev {
        return Err(Errno::XDEV);
    }
    Ok(file)
}

/// The metadata of `name` in `above`, with no link followed and no mount crossed, with the errors
/// of [`open_beneath`]. The file is not opened for reading.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn metadata_beneath(above: &OwnedFd, name: &str) -> Result<rustix::fs::Stat, Errno> {
    let held = rustix::fs::openat2(
        above,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::NO_XDEV | rustix::fs::ResolveFlags::NO_SYMLINKS,
    )?;
    rustix::fs::fstat(&held)
}

/// The metadata of `name` in `above`, with no link followed, and `EXDEV` where it is on another
/// device than `above`.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn metadata_beneath(above: &OwnedFd, name: &str) -> Result<rustix::fs::Stat, Errno> {
    let stat = rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if stat.st_dev != rustix::fs::fstat(above)?.st_dev {
        return Err(Errno::XDEV);
    }
    Ok(stat)
}

/// What names `file` while it is held.
pub(crate) fn file_id(file: &File) -> std::io::Result<FileId> {
    Ok(rustix::fs::fstat(file).map(|stat| id(&stat))?)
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

/// Outside the tests of this crate, no name finds another, no look or open runs a hook, no open beneath gives an errno of
/// a test, and no write, rename or sync of a directory fails for a test.
#[cfg(not(test))]
mod hooks {
    use std::path::Path;

    #[inline(always)]
    pub(super) fn beneath(_: &str) -> Option<rustix::io::Errno> {
        None
    }

    #[inline(always)]
    pub(super) fn found(name: &str) -> &str {
        name
    }

    #[inline(always)]
    pub(super) fn looked() {}

    #[inline(always)]
    pub(super) fn opened() {}

    #[inline(always)]
    pub(super) fn write(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn rename(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn sync(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn synced(_: &Path) {}

    #[inline(always)]
    pub(super) fn named() -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn file_sync(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(super) fn look(_: &str) -> Option<rustix::io::Errno> {
        None
    }

    #[inline(always)]
    pub(super) fn exclusive(
        _: impl FnOnce() -> bool,
    ) -> Result<rustix::fs::RenameFlags, rustix::io::Errno> {
        Ok(rustix::fs::RenameFlags::NOREPLACE)
    }

    #[inline(always)]
    pub(crate) fn body() {}
}

/// [`zone_to_write`] for a write with no fallback, in the tests of this module.
#[cfg(test)]
pub(super) use hooks::made_zone;

/// The seams of the tests of this module and of its parent: a look that a file is swapped after,
/// an open that a file grows after, an open beneath that gives an errno, and a write, a rename or
/// a sync of a directory that fails.
#[cfg(test)]
pub(super) mod hooks {
    use std::path::Path;

    use zone::ZoneId;

    use super::{Directory, PlaceError};

    thread_local! {
        /// What a test of this thread does once, between the next look at a file and its open.
        pub(in super::super) static LOOKED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
        /// What a test of this thread does once, between the next look at the length of an open
        /// file and its read.
        pub(in super::super) static OPENED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
        /// What a test of this thread does after each sync of a file or a directory.
        pub(crate) static SYNCED: std::cell::RefCell<Option<Synced>> =
            const { std::cell::RefCell::new(None) };
        /// The directory whose next sync fails on this thread.
        pub(crate) static FAIL_SYNC_OF: std::cell::RefCell<Option<std::path::PathBuf>> =
            const { std::cell::RefCell::new(None) };
        /// The step that fails next on this thread.
        pub(in super::super) static FAIL: std::cell::RefCell<Option<Fail>> =
            const { std::cell::RefCell::new(None) };
        /// The errno that the next open beneath of this thread gives, as a system with no
        /// `openat2` gives `ENOSYS`, for the name that it names.
        pub(in super::super) static BENEATH: std::cell::RefCell<Option<(String, rustix::io::Errno)>> =
            const { std::cell::RefCell::new(None) };
        /// The errno that the next look of this thread gives, for the name that it names.
        pub(in super::super) static LOOK: std::cell::RefCell<Option<(String, rustix::io::Errno)>> =
            const { std::cell::RefCell::new(None) };
        /// The errno that the next rename of this thread that keeps a taken name gives.
        pub(in super::super) static EXCLUSIVE: std::cell::RefCell<Option<rustix::io::Errno>> =
            const { std::cell::RefCell::new(None) };
        /// The file system of each rename of this thread that keeps a taken name.
        pub(in super::super) static NO_EXCLUSIVE: std::cell::Cell<Option<NoExclusive>> =
            const { std::cell::Cell::new(None) };
        /// How many bodies of a file of this thread were decoded.
        pub(in super::super) static BODIES: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
        /// A name with the name on the disk that a look, an open or a delete of it finds, as in a
        /// directory that folds case.
        pub(in super::super) static FOUND: std::cell::Cell<Option<(&'static str, &'static str)>> =
            const { std::cell::Cell::new(None) };
    }

    /// The name on the disk that `name` finds.
    pub(super) fn found(name: &str) -> &str {
        match FOUND.with(std::cell::Cell::get) {
            Some((at, listed)) if at == name => listed,
            _ => name,
        }
    }

    /// What a test does with each path that was synced.
    pub(crate) type Synced = Box<dyn FnMut(&Path)>;

    /// [`super::zone_to_write`] for a write with no fallback, in the tests of this module.
    pub(in super::super) fn made_zone(
        state_root: &Path,
        id: &ZoneId,
    ) -> Result<Directory, PlaceError> {
        super::zone_to_write(state_root, id, None)
    }

    /// The errno that a test gave the next look at `name`, taken.
    pub(super) fn look(name: &str) -> Option<rustix::io::Errno> {
        LOOK.with(|next| {
            let mut next = next.borrow_mut();
            next.take_if(|(at, _)| at == name).map(|(_, errno)| errno)
        })
    }

    /// A file system with no rename that keeps a taken name.
    #[derive(Debug, Clone, Copy)]
    pub(in super::super) enum NoExclusive {
        /// The system finds a taken name itself, and the file system gives this errno for a free
        /// one.
        Refuses(rustix::io::Errno),
        /// The file system ignores the flag, and writes over a taken name.
        Ignores,
    }

    /// The flags of a rename that keeps a taken name, where `taken` says whether its name is, or
    /// the errno that a test gives it.
    pub(super) fn exclusive(
        taken: impl FnOnce() -> bool,
    ) -> Result<rustix::fs::RenameFlags, rustix::io::Errno> {
        if let Some(errno) = EXCLUSIVE.with(|next| next.borrow_mut().take()) {
            return Err(errno);
        }
        match NO_EXCLUSIVE.with(std::cell::Cell::get) {
            None => Ok(rustix::fs::RenameFlags::NOREPLACE),
            Some(NoExclusive::Refuses(_)) if taken() => Err(rustix::io::Errno::EXIST),
            Some(NoExclusive::Refuses(errno)) => Err(errno),
            Some(NoExclusive::Ignores) => Ok(rustix::fs::RenameFlags::empty()),
        }
    }

    pub(crate) fn body() {
        BODIES.with(|count| count.set(count.get() + 1));
    }

    /// The look at the identity of a new temporary file comes next.
    pub(super) fn named() -> std::io::Result<()> {
        failing(Fail::Named)
    }

    /// The sync of a temporary file comes next.
    pub(super) fn file_sync(_: &Path) -> std::io::Result<()> {
        failing(Fail::FileSync)
    }

    /// The errno that a test gave the next open beneath of `name`, taken.
    pub(super) fn beneath(name: &str) -> Option<rustix::io::Errno> {
        BENEATH.with(|next| {
            let mut next = next.borrow_mut();
            match next.as_ref() {
                Some((at, errno)) if at == name => {
                    let errno = *errno;
                    next.take();
                    Some(errno)
                }
                _ => None,
            }
        })
    }

    /// A step of a write that a test makes fail once.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super) enum Fail {
        Write,
        Rename,
        Sync,
        FileSync,
        Named,
    }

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
        if let Some(mut hook) = LOOKED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// The length of an open file is known, and its read comes next.
    pub(super) fn opened() {
        if let Some(mut hook) = OPENED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// The write of the temporary file `_path` comes next.
    pub(super) fn write(_path: &Path) -> std::io::Result<()> {
        failing(Fail::Write)
    }

    /// The rename onto `_path` comes next.
    pub(super) fn rename(_path: &Path) -> std::io::Result<()> {
        failing(Fail::Rename)
    }

    /// The sync of the directory `path` comes next.
    pub(super) fn sync(path: &Path) -> std::io::Result<()> {
        let named = FAIL_SYNC_OF.with(|next| {
            let mut next = next.borrow_mut();
            next.as_deref() == Some(path) && next.take().is_some()
        });
        match named {
            true => Err(std::io::Error::other("Sync failed in a test")),
            false => failing(Fail::Sync),
        }
    }

    /// The file or the directory `path` was synced.
    pub(super) fn synced(path: &Path) {
        SYNCED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }
}
