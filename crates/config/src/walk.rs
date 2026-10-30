//! Reads below a root through held directories, with no link followed at any step (ADR-030).
//!
//! A [`Directory`] is one directory held open. Every step below it opens relative to it with
//! `O_NOFOLLOW`, so no path below the root is resolved twice, and a directory swapped for a link
//! between a look and an open is refused rather than followed. A walk holds two descriptors for
//! each directory it lists, the directory and its listing, and one for the file it reads. It
//! drops both of a directory when that directory is done. So the walk of a config root, at most
//! four levels deep, holds at most nine.
//!
//! [`Directory::still_named`] proves two things at the moment of the check. The name of a
//! directory names the directory that is held, and a directory that was listed has the same
//! modification and change times as when its listing began. It does not see a directory moved
//! away and moved back, it does not see a change within one tick of a coarse clock, and it is no
//! proof about mounts. A change of the metadata of a listed directory, such as `chmod`, `chown`
//! or an extended attribute, moves its change time as well, so it stops the walk too. That is on
//! purpose: the walk refuses and reads again rather than tell a harmless change from a real one.
//!
//! The limits of ADR-030 stay. The path of the root is resolved once, and `O_NOFOLLOW` covers
//! only its last part, so a link above the root points the whole walk elsewhere. A hard link reads
//! its target, because it is that file under a second name. A mount under the root redirects the
//! walk. And `O_NONBLOCK` keeps the open of a pipe from waiting, but the open of a device node can
//! still wait or act: a file is judged by its descriptor after the open, so a device swapped in
//! after the look is opened before it is refused.
//!
//! On a platform without `openat` the same calls look at each step by its path and then open it,
//! which leaves the race. The server is built for Unix, and this says so.

// The callers come in the next commits of the series in `05-file-watcher.md`, each with its own
// tests. The expectation fails once they all use this module, so it cannot outlive them.
#![expect(
    dead_code,
    reason = "the readers of the config root move here one commit at a time"
)]

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use crate::error::ConfigError;

/// What the walk says about a symbolic link inside a root.
pub(crate) const LINK: &str = "is a symbolic link. A configuration file is one this server \
                               wrote or a person edited in place, not a pointer somewhere else";

/// Why one step of a held walk did not open, read or write. Each names the path of the step.
#[derive(Debug)]
pub(crate) enum Refused {
    /// Nothing is at the path.
    Missing(PathBuf),
    /// A symbolic link is at the path.
    Link(PathBuf),
    /// Something that is not a directory is where a directory belongs.
    NotDirectory(PathBuf),
    /// Something that is not a regular file is where a file belongs.
    NotRegular(PathBuf),
    /// A file holds more than `limit` bytes.
    TooLarge { path: PathBuf, limit: u64 },
    /// The name of a directory no longer names the directory that was read, or the directory
    /// changed while it was read: an entry was added, removed or renamed.
    Changed(PathBuf),
    /// A relative path with a step that is not a plain name, such as `..`, or with no step.
    NotInside(PathBuf),
    /// Any other failure of the filesystem.
    Io(PathBuf, std::io::Error),
}

impl Refused {
    /// The error of this crate, with `setting` as what a refusal of the content is about.
    pub(crate) fn into_config(self, setting: &str) -> ConfigError {
        match self {
            Self::Missing(path) => ConfigError::unreadable(&path, &not_found()),
            Self::Link(path) => ConfigError::invalid(&path, setting, LINK),
            Self::NotDirectory(path) => ConfigError::invalid(&path, setting, "is not a directory"),
            Self::NotRegular(path) => ConfigError::invalid(&path, setting, "is not a regular file"),
            Self::TooLarge { path, limit } => ConfigError::invalid(
                &path,
                setting,
                format!("is larger than {limit} bytes, the most that a file of its kind holds"),
            ),
            Self::Changed(path) => ConfigError::invalid(
                &path,
                setting,
                "changed while it was read: it was moved, removed or replaced, or an entry in it \
                 was. The next pass reads it again",
            ),
            Self::NotInside(path) => ConfigError::invalid(
                &path,
                setting,
                "is not a path of plain names inside the directory it is read from",
            ),
            Self::Io(path, error) => ConfigError::unreadable(&path, &error),
        }
    }
}

/// What the system says for a name that is not there, as a by-path read said it.
fn not_found() -> std::io::Error {
    #[cfg(unix)]
    let error = std::io::Error::from(rustix::io::Errno::NOENT);
    #[cfg(not(unix))]
    let error = std::io::Error::from(std::io::ErrorKind::NotFound);
    error
}

/// What one entry of a directory is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A regular file, with its length as the entry gives it.
    File(u64),
    Directory,
    Link,
    /// A pipe, a socket or a device.
    Other,
}

/// Where a walk calls the hook of a test, which makes a change in the window itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// Before a directory opens: the root, or one below a held directory.
    Directory,
    /// Before a name in a held directory opens, is made, is linked or is removed.
    File,
    /// After a directory was read, before [`Directory::still_named`] looks at its name.
    Listed,
}

#[cfg(test)]
type Hook = Box<dyn FnMut(&Path, Point)>;

#[cfg(test)]
thread_local! {
    /// The hook of a test on this thread ([`hook`]).
    static HOOK: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
}

/// Clears the hook of this thread when it drops, so a test that fails leaves no hook behind.
#[cfg(test)]
pub(crate) struct Hooked;

#[cfg(test)]
impl Drop for Hooked {
    fn drop(&mut self) {
        HOOK.with(|hook| hook.borrow_mut().take());
    }
}

/// Call `change` with the path of each step at each [`Point`], on this thread, until the guard
/// drops.
#[cfg(test)]
pub(crate) fn hook(change: impl FnMut(&Path, Point) + 'static) -> Hooked {
    HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(change)));
    Hooked
}

/// A step of a walk reached `point`, at `path`.
pub(crate) fn reached(path: &Path, point: Point) {
    #[cfg(test)]
    {
        let taken = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(mut change) = taken {
            change(path, point);
            HOOK.with(|hook| {
                hook.borrow_mut().get_or_insert(change);
            });
        }
    }
    #[cfg(not(test))]
    let _ = (path, point);
}

/// The steps of `relative`, each a plain name. `.` is skipped. Anything else, or no step at all,
/// is refused, because a step that is not a name leaves the directory the walk holds.
fn names_of(root: &Path, relative: &Path) -> Result<Vec<OsString>, Refused> {
    let mut names = Vec::new();
    for step in relative.components() {
        match step {
            Component::Normal(name) => names.push(name.to_os_string()),
            Component::CurDir => {}
            _ => return Err(Refused::NotInside(root.join(relative))),
        }
    }
    if names.is_empty() {
        return Err(Refused::NotInside(root.join(relative)));
    }
    Ok(names)
}

/// The directory that holds `relative` under `root`, and the last name of `relative`. Each
/// directory on the way opens relative to the one before it.
pub(crate) fn parent_of(root: &Path, relative: &Path) -> Result<(Directory, OsString), Refused> {
    let mut names = names_of(root, relative)?;
    let last = names.pop().unwrap_or_default();
    let mut directory = Directory::root(root)?;
    for name in &names {
        directory = directory.open(name)?;
    }
    Ok((directory, last))
}

/// The directory at `relative` under `root`, each step opened relative to the one before it.
pub(crate) fn directory_below(root: &Path, relative: &Path) -> Result<Directory, Refused> {
    let mut directory = Directory::root(root)?;
    for name in names_of(root, relative)? {
        directory = directory.open(&name)?;
    }
    Ok(directory)
}

/// Whether anything, a link too, is at `relative` under `root`. A step that cannot be looked at
/// answers with its refusal.
pub(crate) fn there_below(root: &Path, relative: &Path) -> Result<bool, Refused> {
    let (directory, name) = match parent_of(root, relative) {
        Ok(found) => found,
        Err(Refused::Missing(_)) => return Ok(false),
        Err(refused) => return Err(refused),
    };
    match directory.kind(&name) {
        Ok(_) => Ok(true),
        Err(Refused::Missing(_)) => Ok(false),
        Err(refused) => Err(refused),
    }
}

/// The bytes of the regular file at `relative` under `root`, at most `limit` of them.
pub(crate) fn read_below(root: &Path, relative: &Path, limit: u64) -> Result<Vec<u8>, Refused> {
    let (directory, name) = parent_of(root, relative)?;
    directory.read_file(&name, limit)
}

/// The bytes of an open file, refused past `limit` rather than read past it. One byte more than
/// the limit is read, so a file of exactly `limit` bytes is accepted.
pub(crate) fn read_bounded(
    file: std::fs::File,
    path: &Path,
    limit: u64,
) -> Result<Vec<u8>, Refused> {
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|error| Refused::Io(path.to_path_buf(), error))?;
    if contents.len() as u64 > limit {
        return Err(Refused::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(contents)
}

#[cfg(unix)]
pub(crate) use os::Directory;

#[cfg(not(unix))]
pub(crate) use fallback::Directory;

#[cfg(unix)]
mod os {
    use std::cell::Cell;
    use std::ffi::{OsStr, OsString};
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{Kind, Point, Refused, reached};

    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    const FILE: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::CLOEXEC);

    /// The device and the inode, which name one file while it is held.
    type Id = (u64, u64);

    /// The modification and change times of a directory, to the nanosecond.
    type Stamp = (i64, i64, i64, i64);

    // The types of `st_dev` and `st_ino` differ between the backends of rustix.
    #[allow(clippy::unnecessary_cast)]
    fn id(stat: &rustix::fs::Stat) -> Id {
        (stat.st_dev as u64, stat.st_ino as u64)
    }

    // The types of the times differ between the backends of rustix as well.
    #[allow(clippy::unnecessary_cast)]
    fn stamp(stat: &rustix::fs::Stat) -> Stamp {
        (
            stat.st_mtime as i64,
            stat.st_mtime_nsec as i64,
            stat.st_ctime as i64,
            stat.st_ctime_nsec as i64,
        )
    }

    fn io(path: &Path, errno: Errno) -> Refused {
        match errno {
            Errno::NOENT => Refused::Missing(path.to_path_buf()),
            other => Refused::Io(path.to_path_buf(), std::io::Error::from(other)),
        }
    }

    /// Whether `name` in `above` is a link, by a look that does not follow it. For the words of a
    /// refusal only: the open already failed, so what this sees decides nothing.
    fn is_link(above: BorrowedFd<'_>, name: &OsStr) -> bool {
        rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
    }

    /// A directory that did not open as one. Linux and macOS both answer `ENOTDIR` for a link
    /// under `O_DIRECTORY | O_NOFOLLOW`, as for a file, so a second look tells the two apart.
    fn not_a_directory(above: BorrowedFd<'_>, name: &OsStr, path: &Path, errno: Errno) -> Refused {
        match errno {
            Errno::NOTDIR | Errno::LOOP if is_link(above, name) => {
                Refused::Link(path.to_path_buf())
            }
            Errno::NOTDIR => Refused::NotDirectory(path.to_path_buf()),
            other => io(path, other),
        }
    }

    /// A file that did not open. The open of a socket fails before anything can look at the
    /// descriptor, and a link fails by `ELOOP`, so a second look that does not follow says which
    /// it was. Only the words depend on it: the open failed either way.
    fn not_a_file(above: BorrowedFd<'_>, name: &OsStr, path: &Path, errno: Errno) -> Refused {
        if errno == Errno::NOENT {
            return Refused::Missing(path.to_path_buf());
        }
        match rustix::fs::statat(above, name, AtFlags::SYMLINK_NOFOLLOW)
            .map(|stat| FileType::from_raw_mode(stat.st_mode))
        {
            Ok(FileType::Symlink) => Refused::Link(path.to_path_buf()),
            Ok(FileType::RegularFile) | Err(_) => io(path, errno),
            Ok(_) => Refused::NotRegular(path.to_path_buf()),
        }
    }

    /// One directory held open, and the path that names it in a message.
    #[derive(Debug)]
    pub(crate) struct Directory {
        held: OwnedFd,
        id: Id,
        shown: PathBuf,
        /// The times of the directory when its listing began, once it was listed.
        listed: Cell<Option<Stamp>>,
    }

    impl Directory {
        /// The root of a walk. Its path is resolved once, and a link at its last step is refused.
        /// The path is taken apart and put together first, so a trailing `/` cannot make the
        /// kernel follow a link there.
        pub(crate) fn root(path: &Path) -> Result<Self, Refused> {
            let normal: PathBuf = path.components().collect();
            reached(&normal, Point::Directory);
            let held = rustix::fs::open(&normal, DIRECTORY, Mode::empty()).map_err(|errno| {
                not_a_directory(rustix::fs::CWD, normal.as_os_str(), &normal, errno)
            })?;
            Self::from_held(held, normal)
        }

        fn from_held(held: OwnedFd, shown: PathBuf) -> Result<Self, Refused> {
            let stat = rustix::fs::fstat(&held).map_err(|errno| io(&shown, errno))?;
            Ok(Self {
                id: id(&stat),
                held,
                shown,
                listed: Cell::new(None),
            })
        }

        /// The path that names this directory in a message.
        pub(crate) fn path(&self) -> &Path {
            &self.shown
        }

        /// The directory `name` in this one. A link there is refused.
        pub(crate) fn open(&self, name: &OsStr) -> Result<Self, Refused> {
            let shown = self.shown.join(name);
            reached(&shown, Point::Directory);
            let held = rustix::fs::openat(&self.held, name, DIRECTORY, Mode::empty())
                .map_err(|errno| not_a_directory(self.held.as_fd(), name, &shown, errno))?;
            Self::from_held(held, shown)
        }

        /// The names in this directory, without `.` and `..`. The listing opens `.` relative to
        /// the held descriptor, so it lists this directory and never a path. The times of the
        /// directory are taken first, for [`Directory::still_named`].
        pub(crate) fn names(&self) -> Result<Names, Refused> {
            let stat = rustix::fs::fstat(&self.held).map_err(|errno| io(&self.shown, errno))?;
            self.listed.set(Some(stamp(&stat)));
            let listing =
                rustix::fs::Dir::read_from(&self.held).map_err(|errno| io(&self.shown, errno))?;
            Ok(Names {
                listing,
                shown: self.shown.clone(),
            })
        }

        /// What `name` in this directory is, without following a link.
        pub(crate) fn kind(&self, name: &OsStr) -> Result<Kind, Refused> {
            let stat = rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|errno| io(&self.shown.join(name), errno))?;
            Ok(match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Kind::File(u64::try_from(stat.st_size).unwrap_or(0)),
                FileType::Directory => Kind::Directory,
                FileType::Symlink => Kind::Link,
                _ => Kind::Other,
            })
        }

        /// The regular file `name` in this directory, opened without following a link and without
        /// waiting on a pipe, and judged by its descriptor.
        pub(crate) fn open_file(&self, name: &OsStr) -> Result<std::fs::File, Refused> {
            let shown = self.shown.join(name);
            reached(&shown, Point::File);
            let held = rustix::fs::openat(&self.held, name, FILE, Mode::empty())
                .map_err(|errno| not_a_file(self.held.as_fd(), name, &shown, errno))?;
            let stat = rustix::fs::fstat(&held).map_err(|errno| io(&shown, errno))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(Refused::NotRegular(shown));
            }
            Ok(std::fs::File::from(held))
        }

        /// The bytes of the regular file `name` in this directory, at most `limit` of them.
        pub(crate) fn read_file(&self, name: &OsStr, limit: u64) -> Result<Vec<u8>, Refused> {
            let file = self.open_file(name)?;
            super::read_bounded(file, &self.shown.join(name), limit)
        }

        /// Whether `name` in `above` still names this directory, and, where this directory was
        /// listed, whether its times are still those of the moment its listing began. A lookup
        /// that fails for another reason than absence is that failure, not a change.
        pub(crate) fn still_named(&self, above: &Self, name: &OsStr) -> Result<(), Refused> {
            reached(&self.shown, Point::Listed);
            let stat = match rustix::fs::statat(&above.held, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => return Err(Refused::Changed(self.shown.clone())),
                Err(errno) => return Err(io(&self.shown, errno)),
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Symlink => Err(Refused::Link(self.shown.clone())),
                FileType::Directory if id(&stat) == self.id => match self.listed.get() {
                    Some(listed) if listed != stamp(&stat) => {
                        Err(Refused::Changed(self.shown.clone()))
                    }
                    _ => Ok(()),
                },
                _ => Err(Refused::Changed(self.shown.clone())),
            }
        }

        /// Whether a directory that was listed still has the times it had when its listing began.
        /// For the root of a walk, which has no parent to look it up in.
        pub(crate) fn still_listed(&self) -> Result<(), Refused> {
            reached(&self.shown, Point::Listed);
            let stat = rustix::fs::fstat(&self.held).map_err(|errno| io(&self.shown, errno))?;
            match self.listed.get() {
                Some(listed) if listed != stamp(&stat) => Err(Refused::Changed(self.shown.clone())),
                _ => Ok(()),
            }
        }
    }

    /// The names of one held directory, as [`Directory::names`] lists them.
    pub(crate) struct Names {
        listing: rustix::fs::Dir,
        shown: PathBuf,
    }

    impl Iterator for Names {
        type Item = Result<OsString, Refused>;

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                let entry = match self.listing.next()? {
                    Ok(entry) => entry,
                    Err(errno) => return Some(Err(io(&self.shown, errno))),
                };
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if name != "." && name != ".." {
                    return Some(Ok(name.to_os_string()));
                }
            }
        }
    }
}

/// The same calls by path, where `openat` does not exist. Each step is looked at and then opened,
/// so a link swapped in between is followed. Nothing ships on such a platform.
#[cfg(not(unix))]
mod fallback {
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use super::{Kind, Point, Refused, reached};

    fn io(path: &Path, error: std::io::Error) -> Refused {
        match error.kind() {
            std::io::ErrorKind::NotFound => Refused::Missing(path.to_path_buf()),
            _ => Refused::Io(path.to_path_buf(), error),
        }
    }

    fn directory(path: PathBuf) -> Result<Directory, Refused> {
        reached(&path, Point::Directory);
        match std::fs::symlink_metadata(&path) {
            Ok(found) if found.file_type().is_symlink() => Err(Refused::Link(path)),
            Ok(found) if found.is_dir() => Ok(Directory { shown: path }),
            Ok(_) => Err(Refused::NotDirectory(path)),
            Err(error) => Err(io(&path, error)),
        }
    }

    #[derive(Debug)]
    pub(crate) struct Directory {
        shown: PathBuf,
    }

    impl Directory {
        pub(crate) fn root(path: &Path) -> Result<Self, Refused> {
            directory(path.components().collect())
        }

        pub(crate) fn path(&self) -> &Path {
            &self.shown
        }

        pub(crate) fn open(&self, name: &OsStr) -> Result<Self, Refused> {
            directory(self.shown.join(name))
        }

        pub(crate) fn names(&self) -> Result<Names, Refused> {
            let listing = std::fs::read_dir(&self.shown).map_err(|error| io(&self.shown, error))?;
            Ok(Names {
                listing,
                shown: self.shown.clone(),
            })
        }

        pub(crate) fn kind(&self, name: &OsStr) -> Result<Kind, Refused> {
            let path = self.shown.join(name);
            let found = std::fs::symlink_metadata(&path).map_err(|error| io(&path, error))?;
            let kind = found.file_type();
            Ok(if kind.is_symlink() {
                Kind::Link
            } else if kind.is_dir() {
                Kind::Directory
            } else if kind.is_file() {
                Kind::File(found.len())
            } else {
                Kind::Other
            })
        }

        pub(crate) fn open_file(&self, name: &OsStr) -> Result<std::fs::File, Refused> {
            let path = self.shown.join(name);
            reached(&path, Point::File);
            if self.kind(name)? == Kind::Link {
                return Err(Refused::Link(path));
            }
            let file = std::fs::File::open(&path).map_err(|error| io(&path, error))?;
            match file.metadata() {
                Ok(found) if found.is_file() => Ok(file),
                Ok(_) => Err(Refused::NotRegular(path)),
                Err(error) => Err(io(&path, error)),
            }
        }

        pub(crate) fn read_file(&self, name: &OsStr, limit: u64) -> Result<Vec<u8>, Refused> {
            let file = self.open_file(name)?;
            super::read_bounded(file, &self.shown.join(name), limit)
        }

        /// Without a descriptor there is no identity to compare, so this checks the kind alone.
        pub(crate) fn still_named(&self, above: &Self, name: &OsStr) -> Result<(), Refused> {
            reached(&self.shown, Point::Listed);
            match above.kind(name) {
                Ok(Kind::Directory) => Ok(()),
                Ok(Kind::Link) => Err(Refused::Link(self.shown.clone())),
                Ok(_) | Err(Refused::Missing(_)) => Err(Refused::Changed(self.shown.clone())),
                Err(other) => Err(other),
            }
        }

        /// Without a descriptor there are no times to compare.
        pub(crate) fn still_listed(&self) -> Result<(), Refused> {
            reached(&self.shown, Point::Listed);
            Ok(())
        }
    }

    pub(crate) struct Names {
        listing: std::fs::ReadDir,
        shown: PathBuf,
    }

    impl Iterator for Names {
        type Item = Result<OsString, Refused>;

        fn next(&mut self) -> Option<Self::Item> {
            Some(
                self.listing
                    .next()?
                    .map(|entry| entry.file_name())
                    .map_err(|error| io(&self.shown, error)),
            )
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{Directory, Point, Refused, hook, parent_of, read_below};

    /// A root with `zones/home/records.zone`, and beside it a directory outside the root that holds
    /// a file of the same name with other bytes.
    fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("zones/home")).unwrap();
        std::fs::write(root.join("zones/home/records.zone"), "inside\n").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("records.zone"), "outside\n").unwrap();
        (dir, root, outside)
    }

    /// Move `at` away to `moved`, and put a link to `to` in its place.
    fn swap(at: &Path, moved: &Path, to: &Path) {
        std::fs::rename(at, moved).unwrap();
        symlink(to, at).unwrap();
    }

    /// A directory swapped for a link right before its open is refused, and nothing outside is
    /// read. Without the swap the same read gives the file inside. Breaking `Directory::open` to
    /// follow a link reads `outside`.
    #[test]
    fn a_directory_swapped_for_a_link_before_its_open_is_refused() {
        let (dir, root, outside) = tree();
        let relative = Path::new("zones/home/records.zone");
        assert_eq!(read_below(&root, relative, 64).unwrap(), b"inside\n");

        let at = root.join("zones/home");
        let moved = dir.path().join("moved");
        let _hooked = {
            let (at, outside) = (at.clone(), outside.clone());
            hook(move |path, point| {
                if path == at && point == Point::Directory && !moved.exists() {
                    swap(&at, &moved, &outside);
                }
            })
        };
        match read_below(&root, relative, 64) {
            Err(Refused::Link(path)) => assert_eq!(path, at),
            other => panic!("the link was not refused: {other:?}"),
        }
    }

    /// A root that is a link is refused, with a trailing `/` too, which would make the kernel
    /// follow it. The directory it points at opens.
    #[test]
    fn a_root_that_is_a_link_is_refused() {
        let (dir, root, _) = tree();
        let linked = dir.path().join("linked");
        symlink(&root, &linked).unwrap();
        for path in [
            linked.clone(),
            PathBuf::from(format!("{}/", linked.display())),
        ] {
            match Directory::root(&path) {
                Err(Refused::Link(shown)) => assert_eq!(shown, linked),
                other => panic!("{} opened: {other:?}", path.display()),
            }
        }
        assert_eq!(Directory::root(&root).unwrap().path(), root);
    }

    /// A file of `limit` bytes reads, and one byte more is refused.
    #[test]
    fn a_file_reads_up_to_its_bound_and_not_past_it() {
        let (_dir, root, _) = tree();
        let relative = Path::new("zones/home/records.zone");
        assert_eq!(read_below(&root, relative, 7).unwrap(), b"inside\n");
        match read_below(&root, relative, 6) {
            Err(Refused::TooLarge { limit: 6, .. }) => {}
            other => panic!("read past the bound: {other:?}"),
        }
    }

    /// A pipe and a socket are refused at once as no regular file, rather than waited on or
    /// reported as a failure of the system, and a link in place of the file is refused by name.
    /// The open of a socket fails before the descriptor can be looked at.
    #[test]
    fn a_pipe_a_socket_or_a_link_where_a_file_belongs_is_refused() {
        let (_dir, root, outside) = tree();
        let pipe = root.join("zones/home/pipe.zone");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");
        let socket = root.join("zones/home/socket.zone");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        for (name, path) in [("pipe.zone", &pipe), ("socket.zone", &socket)] {
            match read_below(&root, &Path::new("zones/home").join(name), 64) {
                Err(Refused::NotRegular(refused)) => assert_eq!(&refused, path),
                other => panic!("{name} read: {other:?}"),
            }
        }
        symlink(
            outside.join("records.zone"),
            root.join("zones/home/linked.zone"),
        )
        .unwrap();
        match read_below(&root, Path::new("zones/home/linked.zone"), 64) {
            Err(Refused::Link(_)) => {}
            other => panic!("a link read: {other:?}"),
        }
    }

    /// The name of a held directory still names it while nothing changed, and not after a move,
    /// a removal, a fresh directory of that name, a link of that name, or a new entry in it once
    /// it was listed.
    #[test]
    fn a_held_directory_knows_when_its_name_or_its_entries_changed() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change); 5] = [
            ("moved", |at, beside| std::fs::rename(at, beside).unwrap()),
            ("removed", |at, _| std::fs::remove_dir_all(at).unwrap()),
            ("replaced", |at, beside| {
                std::fs::rename(at, beside).unwrap();
                std::fs::create_dir(at).unwrap();
            }),
            ("linked", |at, beside| swap(at, beside, beside)),
            ("added to", |at, _| {
                std::fs::write(at.join("new.zone"), "x\n").unwrap()
            }),
        ];
        for (what, change) in changes {
            let (dir, root, _) = tree();
            let above = Directory::root(&root.join("zones")).unwrap();
            let held = above.open(OsStr::new("home")).unwrap();
            let _ = held.names().unwrap().count();
            held.still_named(&above, OsStr::new("home")).unwrap();
            // A tick of a coarse clock, so the times of the directory can differ.
            std::thread::sleep(std::time::Duration::from_millis(20));
            change(&root.join("zones/home"), &dir.path().join("beside"));
            match (what, held.still_named(&above, OsStr::new("home"))) {
                ("linked", Err(Refused::Link(_))) => {}
                (_, Err(Refused::Changed(path))) if what != "linked" => {
                    assert_eq!(path, root.join("zones/home"));
                }
                (_, other) => panic!("{what}: {other:?}"),
            }
        }
    }

    /// A path with a step that is not a plain name, or with no step, is refused before anything
    /// opens. `.` is no step.
    #[test]
    fn a_path_that_leaves_the_root_is_refused() {
        let (_dir, root, _) = tree();
        for relative in [
            "../outside/records.zone",
            "/etc/passwd",
            "",
            "zones/../zones/x",
        ] {
            match parent_of(&root, Path::new(relative)) {
                Err(Refused::NotInside(_)) => {}
                other => panic!("{relative:?} was walked: {other:?}"),
            }
        }
        assert_eq!(
            read_below(&root, Path::new("./zones/home/records.zone"), 64).unwrap(),
            b"inside\n"
        );
    }
}
