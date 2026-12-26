//! The read of a journal file of the state root by a reader that must answer whatever stands at its
//! place: a restore, which holds the claim of the state root while it reads, the start, its scan
//! and its replay, the journal commands, the check of a hand edit, and each reader of the running
//! server: a checkpoint, its trigger and the gauge of the journals, a prune and its copy, the
//! finish of a new journal and the marks of a generation. Outside this module, the code of
//! `config` and `zone-store` that names the journal, its new journal or the copy of a prune opens
//! such a file only to make it with `create_new`, which opens nothing that stands at the name. A
//! test of the sources holds that by the names in each function, and so cannot see a path that a
//! caller made. The directories on the way open with no wait ([`open_directory`]).
//!
//! Each read opens the state root by its path, as the server opens it, so a link at the path of the
//! state root is followed, and two reads can meet two roots where the path moved between them. A
//! reader that holds the path of `zones` rather than of the state root opens the directory above
//! `zones` by its path the same way. Each step below the root opens relative to the directory above
//! it, with `O_NOFOLLOW`: `zones`, the directory of the zone and the journal. So a link at any of
//! them is refused, rather than followed to a file that is not the journal of this node.
//!
//! The journal is looked at before it opens, with no link followed, and anything but a regular
//! file is refused unopened: a named pipe, a socket or a device. It then opens with `O_NONBLOCK`
//! too, so a pipe swapped in after the look answers at once, rather than wait for a writer that
//! never comes, and its descriptor must be the regular file of the look. So a device opens only
//! where it was swapped in between the look and the open. A hard link reads its target, which is
//! that file under a second name.
//!
//! A writer of the journal, such as the start, which appends to the file it read, opens it the same
//! way for reading and writing ([`open`]): the same look before the open, and the same check of the
//! descriptor after it. Opened for reading and writing by its path, a named pipe does not wait at
//! its open but at its read, which no other writer ever ends, so the look refuses it before that.

use std::ffi::OsStr;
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
    let at = Place {
        above: state_root,
        zones: OsStr::new(crate::zones::DIR),
        shown: state_root.join(crate::zones::DIR),
    };
    octets(os::open(&at, zone, Name::Journal, Access::Read)?)
}

/// Which file of the directory of a zone a held open takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name {
    /// The journal, `updates.jnl`.
    Journal,
    /// The new journal that a cut or a remake writes beside it, `updates.jnl.new`.
    New,
    /// The copy of a prune, `updates.jnl.prune`, which the prune reads again before its rename.
    Prune,
}

impl Name {
    /// The name of the file in the directory of its zone.
    fn file(self) -> std::ffi::OsString {
        match self {
            Self::Journal => FILE.into(),
            Self::New => format!("{FILE}.new").into(),
            Self::Prune => super::rewrite::PRUNED.into(),
        }
    }
}

/// The directory at `path`, opened by its path to be synced, with no wait: where something that
/// is not a directory stands there, such as a named pipe, the open fails at once rather than wait
/// for a writer.
///
/// # Errors
///
/// An open that fails, and something that is not a directory at `path`.
pub fn open_directory(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        rustix::fs::open(path, flags, Mode::empty())
            .map(std::fs::File::from)
            .map_err(std::io::Error::from)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// The file `name` of zone `zone` in the directory `zones` of a state root, opened for reading
/// with the look before the open and the check of the descriptor of [`read`], and not read yet:
/// `None` where nothing stands at its place. The directory above `zones` opens by its path, and
/// `zones`, the directory of the zone and the file each relative to the one above, with no link
/// followed.
///
/// # Errors
///
/// A link at `zones`, at the directory of the zone or at the file; something that is not a
/// directory where one belongs; a file that is not a regular file, or that was swapped between
/// the look and the open; and an open that fails.
pub fn reader(zones: &Path, zone: &ZoneId, name: Name) -> Result<Option<Held>, Unread> {
    os::open(&Place::of_zones(zones)?, zone, name, Access::Read)
}

/// The journal file of zone `zone` in the directory `zones` of a state root, opened for reading and
/// writing, with all its octets, as [`read`] reads them: `None` where nothing stands at its place.
/// For a writer of the journal, which appends to the file that it read. The directory above `zones`
/// opens by its path, and `zones`, the directory of the zone and the journal each relative to the
/// one above, with no link followed. The file stands after its last octet.
///
/// # Errors
///
/// Those of [`read`], and a journal that this process may not write.
pub fn open(zones: &Path, zone: &ZoneId) -> Result<Option<(std::fs::File, Vec<u8>)>, Unread> {
    open_writer(zones, zone).map_err(|failed| match failed {
        WriterFailed::Open(unread) | WriterFailed::Read(unread) => unread,
    })
}

/// Where the held open of a writer failed ([`open_writer`]): at the open of the journal or of a
/// directory above it, or at the read of the journal once it opened.
#[derive(Debug)]
pub(crate) enum WriterFailed {
    Open(Unread),
    Read(Unread),
}

/// [`open`], with the step that failed, so the error of a writer says whether it could not open
/// the journal or could not read it.
pub(crate) fn open_writer(
    zones: &Path,
    zone: &ZoneId,
) -> Result<Option<(std::fs::File, Vec<u8>)>, WriterFailed> {
    let at = Place::of_zones(zones).map_err(WriterFailed::Open)?;
    match os::open(&at, zone, Name::Journal, Access::Write).map_err(WriterFailed::Open)? {
        Some(opened) => opened.take().map(Some).map_err(WriterFailed::Read),
        None => Ok(None),
    }
}

/// [`read`], for a reader that holds the path of the directory `zones` of a state root rather
/// than the state root: the directory above `zones` opens by its path, and `zones` below it with
/// no link followed.
///
/// # Errors
///
/// Those of [`read`].
pub fn read_in(zones: &Path, zone: &ZoneId) -> Result<Option<Vec<u8>>, Unread> {
    octets(reader(zones, zone, Name::Journal)?)
}

/// The octets of `opened`, or `None` where nothing was opened.
fn octets(opened: Option<Held>) -> Result<Option<Vec<u8>>, Unread> {
    opened
        .map(|opened| opened.take().map(|(_, bytes)| bytes))
        .transpose()
}

/// A file of the directory of a zone held open past the look and the check of its descriptor,
/// and not read yet ([`reader`]).
#[derive(Debug)]
pub struct Held {
    file: std::fs::File,
    path: PathBuf,
    /// The length that the descriptor gave.
    length: u64,
    /// The directory of the zone, held open, where the platform holds directories open.
    directory: Option<std::fs::File>,
}

impl Held {
    /// The path of the file, for the words of an error.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sync the file and the directory of its zone, as a reader does that must not read a frame
    /// from the cache alone. The directory is the one that the open held, not one found again by
    /// its path.
    ///
    /// # Errors
    ///
    /// A sync that fails, with the path of what it synced.
    pub fn sync(&self) -> Result<(), Unread> {
        let failed = |path: PathBuf| move |source| Unread::Io { path, source };
        super::hooks::held_sync_fails()
            .and_then(|()| self.file.sync_all())
            .map_err(failed(self.path.clone()))?;
        let directory = self.path.parent().unwrap_or(Path::new("."));
        match &self.directory {
            Some(held) => held.sync_all(),
            None => open_directory(directory).and_then(|opened| opened.sync_all()),
        }
        .map_err(failed(directory.to_path_buf()))
    }

    /// The file with all its octets, as [`read`] reads them, and the file standing after its last
    /// octet.
    ///
    /// # Errors
    ///
    /// A file that grew past the length of its descriptor, that the memory cannot hold, or whose
    /// read fails.
    pub fn take(self) -> Result<(std::fs::File, Vec<u8>), Unread> {
        let bytes = whole(&self.file, &self.path, self.length)?;
        Ok((self.file, bytes))
    }

    /// The file, at its first octet, for a reader that reads a part of it.
    pub fn into_file(self) -> std::fs::File {
        self.file
    }
}

/// Where the directory of the zones stands: `zones` in the directory `above`, which opens by its
/// path, and the path that the words of an error name it by.
struct Place<'a> {
    above: &'a Path,
    zones: &'a OsStr,
    shown: PathBuf,
}

impl<'a> Place<'a> {
    /// The place of the directory `zones`: its last name in the directory above it. A path with no
    /// last name, such as `/`, names no directory of the zones.
    fn of_zones(zones: &'a Path) -> Result<Self, Unread> {
        let Some(name) = zones.file_name() else {
            return Err(Unread::NotDirectory(zones.to_path_buf()));
        };
        let above = match zones.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        Ok(Self {
            above,
            zones: name,
            shown: zones.to_path_buf(),
        })
    }

    /// The path of the directory of `zone`, for the words of an error.
    fn zone(&self, zone: &ZoneId) -> PathBuf {
        self.shown.join(zone.as_str())
    }

    /// The path of the file `name` of `zone`, for the words of an error.
    fn file(&self, zone: &ZoneId, name: Name) -> PathBuf {
        self.zone(zone).join(name.file())
    }
}

/// How a held open takes the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// To read it alone.
    Read,
    /// To read it and append to it.
    Write,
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

/// The octets of `file`, whose descriptor gives `length`. The buffer is made for that length at
/// once, and one octet more is read, so a file that grew after its length was looked at is refused
/// rather than read without an end. A buffer that the memory cannot hold is a refusal of its own,
/// not an abort.
pub(super) fn whole(file: &std::fs::File, path: &Path, length: u64) -> Result<Vec<u8>, Unread> {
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

#[cfg(unix)]
mod os {
    use std::ffi::OsStr;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    use zone::ZoneId;

    use super::{Access, Held, Name, Place, Unread};

    /// A directory below the state root: never through a link.
    const BELOW: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    /// The journal: never through a link, and with no wait on a named pipe.
    const JOURNAL: OFlags = OFlags::NOFOLLOW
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
    fn below(above: &OwnedFd, name: &OsStr, shown: PathBuf) -> Result<Option<OwnedFd>, Unread> {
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
    fn kind(above: &OwnedFd, name: &OsStr) -> Option<(FileType, (u64, u64))> {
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

    pub(super) fn open(
        at: &Place<'_>,
        zone: &ZoneId,
        name: Name,
        access: Access,
    ) -> Result<Option<Held>, Unread> {
        let path = at.file(zone, name);
        let name = name.file();
        let file = name.as_os_str();
        let Some(root) = root(at.above)? else {
            return Ok(None);
        };
        let Some(zones) = below(&root, at.zones, at.shown.clone())? else {
            return Ok(None);
        };
        let Some(directory) = below(&zones, OsStr::new(zone.as_str()), at.zone(zone))? else {
            return Ok(None);
        };
        // The look first, so that nothing but a regular file is opened at all.
        let looked = match rustix::fs::statat(&directory, file, AtFlags::SYMLINK_NOFOLLOW) {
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
        let flags = match access {
            Access::Read => JOURNAL | OFlags::RDONLY,
            Access::Write => JOURNAL | OFlags::RDWR,
        };
        let held = match rustix::fs::openat(&directory, file, flags, Mode::empty()) {
            Ok(held) => held,
            // Gone between the look and the open.
            Err(Errno::NOENT) => return Err(Unread::Changed(path)),
            // A link gives `ELOOP` on Linux and other errors elsewhere, and a socket gives
            // `ENXIO`: a second look says what was swapped in.
            Err(errno) => {
                return Err(match kind(&directory, file) {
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
        if access == Access::Write {
            // A regular file never waits, so the flag that kept the open from waiting goes, and
            // the appends of the writer are as they were through an open by the path.
            let flags = rustix::fs::fcntl_getfl(&held).map_err(|errno| io(path.clone(), errno))?;
            rustix::fs::fcntl_setfl(&held, flags.difference(OFlags::NONBLOCK))
                .map_err(|errno| io(path.clone(), errno))?;
        }
        Ok(Some(Held {
            file: std::fs::File::from(held),
            path,
            length: u64::try_from(stat.st_size).unwrap_or(0),
            directory: Some(std::fs::File::from(directory)),
        }))
    }

    pub(super) fn zones(state_root: &Path) -> Result<Vec<ZoneId>, Unread> {
        let zones_path = state_root.join(crate::zones::DIR);
        let Some(root) = root(state_root)? else {
            return Ok(Vec::new());
        };
        let Some(zones) = below(&root, OsStr::new(crate::zones::DIR), zones_path.clone())? else {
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

    use super::{Access, Held, Name, Place, Unread};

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

    pub(super) fn open(
        at: &Place<'_>,
        zone: &ZoneId,
        name: Name,
        access: Access,
    ) -> Result<Option<Held>, Unread> {
        if !at.above.is_dir()
            || directory(at.shown.clone())?.is_none()
            || directory(at.zone(zone))?.is_none()
        {
            return Ok(None);
        }
        let path = at.file(zone, name);
        let length = match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => return Err(Unread::Link(path)),
            Ok(found) if !found.is_file() => return Err(Unread::NotRegular(path)),
            Ok(found) => found.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Unread::Io { path, source }),
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(access == Access::Write)
            .open(&path)
            .map_err(|source| Unread::Io {
                path: path.clone(),
                source,
            })?;
        Ok(Some(Held {
            file,
            path,
            length,
            directory: None,
        }))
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

/// Outside the tests of this crate, nothing runs between the look at a journal and its open.
#[cfg(not(test))]
mod hooks {
    #[cfg_attr(not(unix), allow(dead_code))]
    #[inline(always)]
    pub(super) fn looked() {}
}

/// The seam of a test between the look at a journal and its open, where a test swaps the file.
#[cfg(test)]
mod hooks {
    thread_local! {
        /// What a test of this thread does between the look at a journal and its open.
        pub(super) static LOOKED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The look at a journal is done, and its open comes next.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn looked() {
        LOOKED.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}
