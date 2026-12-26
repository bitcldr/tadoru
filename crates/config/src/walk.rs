//! Reads and writes below a root through held directories, with no link followed at any step.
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
//! These limits stay. The path of the root is resolved once, and `O_NOFOLLOW` covers only its last
//! part, so a link above the root points the whole walk elsewhere. A hard link reads its target,
//! because it is that file under a second name. A mount under the root redirects the walk. And
//! `O_NONBLOCK` keeps the open of a pipe from waiting, but the open of a device node can still wait
//! or act: a file is judged by its descriptor after the open, so a device swapped in after the look
//! is opened before it is refused.
//!
//! On a platform without `openat` the same calls look at each step by its path and then open it,
//! which leaves the race. The server is built for Unix, and this says so.

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use settings::error::ConfigError;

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
    /// A write or a removal met a save that the caller did not know, and no copy of it was kept.
    /// Nothing deleted it: it is at `left`, for the reason `why`. `done` says that the write or
    /// the removal itself happened all the same.
    Unkept {
        path: PathBuf,
        left: PathBuf,
        done: bool,
        why: Box<ConfigError>,
    },
}

impl Refused {
    /// The same refusal, where a save that has no copy says with `done` whether the write or the
    /// removal happened.
    #[cfg(unix)]
    fn after(mut self, happened: bool) -> Self {
        if let Self::Unkept { done, .. } = &mut self {
            *done = happened;
        }
        self
    }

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
            Self::Unkept {
                path, left, why, ..
            } => ConfigError::invalid(
                &path,
                setting,
                format!(
                    "was saved in the moment before the server wrote or removed it, and no copy \
                     of that save can be kept: {}, {}. The save is at {}",
                    why.file.display(),
                    why.problem,
                    left.display()
                ),
            ),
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
    /// After the temporary file of a write is flushed, before it takes the place of its name.
    Renaming,
    /// After a write found nothing at its name, before its file takes the name.
    Placing,
    /// On a disk that cannot exchange two names, after the last look at the name and before the
    /// rename over it.
    Overwriting,
    /// Before a removal takes the file away from its name.
    Taking,
    /// After the caller judged the bytes of the file that was taken, before that file goes.
    Judged,
    /// After the file that was taken was read for the last time, before its name is looked at once
    /// more and it goes.
    Deleting,
    /// After a new file is linked under its name, before anything looks at it or flushes the
    /// directory.
    Linked,
}

// The hooks of the tests of the walk: a change at each point of a step, and a sync of a directory
// that fails. Only a test of this crate builds it.
#[cfg(test)]
mod hooks;
#[cfg(test)]
pub(crate) use hooks::{
    Hooked, fail_next_sync, fail_sync_after, hook, without_exchange, without_links,
};

/// A build that is no test of this crate has the fallbacks of the hooks of the walk, which give
/// what the walk does alone: no change at a point of a step, no sync that fails, every step that the
/// disk offers, and one line for each process about a disk that lacks one.
#[cfg(not(test))]
mod hooks {
    use std::path::Path;

    use super::Point;

    #[inline(always)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn sync_fails() -> bool {
        false
    }

    #[inline(always)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn no_exchange() -> bool {
        false
    }

    #[inline(always)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn no_links() -> bool {
        false
    }

    /// Whether nothing said yet, in this process, that the disk cannot exchange two names.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) fn first_without_exchange() -> bool {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        super::first(&SAID)
    }

    #[inline(always)]
    pub(super) fn reached(_: &Path, _: Point) {}
}

/// Whether nothing asked this of `said` before.
#[cfg_attr(not(unix), allow(dead_code))]
fn first(said: &std::sync::atomic::AtomicBool) -> bool {
    !said.swap(true, std::sync::atomic::Ordering::Relaxed)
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

/// Whether each step of `relative` under `root` is the name of an entry, byte for byte. On a disk
/// that ignores case, [`there_below`] finds `Old.md` under the name `old.md`, and this does not:
/// it reads the names that the directory holds. A step that cannot be looked at answers with its
/// refusal.
pub(crate) fn named_below(root: &Path, relative: &Path) -> Result<bool, Refused> {
    let mut names = names_of(root, relative)?;
    let last = names.pop().unwrap_or_default();
    let holds = |directory: &Directory, name: &OsString| {
        for entry in directory.names()? {
            if entry? == *name {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let mut directory = Directory::root(root)?;
    for name in &names {
        if !holds(&directory, name)? {
            return Ok(false);
        }
        directory = match directory.open(name) {
            Ok(below) => below,
            Err(Refused::Missing(_)) => return Ok(false),
            Err(refused) => return Err(refused),
        };
    }
    holds(&directory, &last)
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

/// What a caller does with the bytes that a write or a removal takes away from a name, before they
/// go. It keeps a copy of a text that it does not know yet, and answers why where it cannot. Then
/// nothing deletes the file, and the refusal says where it is ([`Refused::Unkept`]).
pub(crate) type Keep<'k> = dyn FnMut(&[u8]) -> Result<(), ConfigError> + 'k;

/// How often a write looks again where another writer changed the name or the file in between.
#[cfg(unix)]
const TRIES: usize = 8;

/// The most bytes of the name of a file that a hidden name beside it repeats, so that a long name
/// still has one.
const REPEATED: usize = 180;

/// How each hidden name of [`hidden_beside`] ends.
const OURS: &str = ".tadoru.tmp";

/// The hidden name beside `name` for the next text of a write, or for the file that a write or a
/// removal took: `.NAME.PID.RANDOM.tadoru.tmp`. The walk of the config root skips it, and
/// [`name_behind`] reads the name back out of it. The word `tadoru` is there because a start
/// deletes such a file, so no other program may use the form.
pub(crate) fn hidden_beside(name: &std::ffi::OsStr) -> OsString {
    let text = name.to_string_lossy();
    let mut end = text.len().min(REPEATED);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    OsString::from(format!(
        ".{}.{}.{:016x}{OURS}",
        &text[..end],
        std::process::id(),
        rand::random::<u64>()
    ))
}

/// The name of the file that `hidden` stands beside, where it has the form of [`hidden_beside`]. A
/// name that was cut there comes back cut ([`may_be_cut`]).
pub(crate) fn name_behind(hidden: &std::ffi::OsStr) -> Option<&str> {
    let rest = hidden.to_str()?.strip_prefix('.')?.strip_suffix(OURS)?;
    let (rest, random) = rest.rsplit_once('.')?;
    let (name, process) = rest.rsplit_once('.')?;
    let form = random.len() == 16
        && random
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && !process.is_empty()
        && process.bytes().all(|byte| byte.is_ascii_digit())
        && !name.is_empty();
    form.then_some(name)
}

/// Whether `name`, which [`name_behind`] gave, can be the start of a longer name. The cut falls on
/// the start of a character, so up to three bytes before [`REPEATED`].
pub(crate) fn may_be_cut(name: &str) -> bool {
    name.len() + 3 >= REPEATED
}

/// The directories from a root down to the parent of one file, each opened relative to the one
/// before it, with the names between them, so a write can look at every step again once it is
/// done.
struct Chain {
    held: Vec<Directory>,
    names: Vec<OsString>,
    last: OsString,
}

impl Chain {
    /// The chain of `relative` under `root`, with each missing directory on the way made.
    fn made(root: &Path, relative: &Path) -> Result<Self, Refused> {
        let mut names = names_of(root, relative)?;
        let last = names.pop().unwrap_or_default();
        let mut held = vec![Directory::root(root)?];
        for name in &names {
            let below = held
                .last()
                .map_or_else(|| Directory::root(root), |above| above.open_or_make(name))?;
            held.push(below);
        }
        Ok(Self { held, names, last })
    }

    /// The directory that holds the file.
    fn parent(&self) -> Option<&Directory> {
        self.held.last()
    }

    /// Each name of the chain still names the directory that was opened by it, from the deepest
    /// up. A write into a directory that was moved away is a write nobody can read at its path.
    fn still_held(&self) -> Result<(), Refused> {
        for (index, name) in self.names.iter().enumerate().rev() {
            if let (Some(above), Some(below)) = (self.held.get(index), self.held.get(index + 1)) {
                below.still_named(above, name)?;
            }
        }
        Ok(())
    }
}

/// Write `contents` to `relative` under `root`, all of it or none of it, with the missing
/// directories on the way made with [`crate::DIRECTORY_MODE`]. The mode of the file is `mode`,
/// narrowed to the mode of a regular file already there, so a file somebody made `0600` stays
/// `0600`. Each directory on the way is looked at again after the write, so a write into a
/// directory moved away in the middle is refused rather than reported done.
///
/// `keep` gets the bytes of the file that the write really took away from the name, at most
/// `limit` of them, before that file goes.
pub(crate) fn write_below(
    root: &Path,
    relative: &Path,
    contents: &[u8],
    mode: u32,
    limit: u64,
    keep: &mut Keep<'_>,
) -> Result<(), Refused> {
    let chain = Chain::made(root, relative)?;
    let parent = chain
        .parent()
        .ok_or_else(|| Refused::NotInside(root.join(relative)))?;
    let written = parent.replace_file(&chain.last, contents, mode, limit, keep);
    match (written, chain.still_held()) {
        (Ok(()), held) => held,
        (Err(refused), Ok(())) => Err(refused),
        (Err(refused), Err(_)) => Err(refused.after(false)),
    }
}

/// Write `contents` to `relative` under `root` as [`write_below`] does, and only where nothing is
/// at the name. `false` is a name that something holds by now, which stays as it is.
pub(crate) fn create_below(
    root: &Path,
    relative: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<bool, Refused> {
    let chain = Chain::made(root, relative)?;
    let parent = chain
        .parent()
        .ok_or_else(|| Refused::NotInside(root.join(relative)))?;
    let made = parent.create_new(&chain.last, contents, mode)?;
    chain.still_held()?;
    Ok(made)
}

/// Remove the file at `relative` under `root`. `keep` gets the bytes of the file that really stood
/// there, at most `limit` of them, before that file goes.
pub(crate) fn remove_below(
    root: &Path,
    relative: &Path,
    limit: u64,
    keep: &mut Keep<'_>,
) -> Result<(), Refused> {
    let (directory, name) = parent_of(root, relative)?;
    directory.remove_file(&name, limit, keep)
}

#[cfg(unix)]
pub(crate) use os::Directory;

#[cfg(not(unix))]
pub(crate) use fallback::Directory;

#[cfg(unix)]
mod os {
    use std::cell::Cell;
    use std::ffi::{OsStr, OsString};
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
    use rustix::io::Errno;
    use settings::error::ConfigError;

    use super::{Keep, Kind, Point, Refused, TRIES, hidden_beside, hooks};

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

    // `mode_t` is a `u32` on Linux and a `u16` on macOS.
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn mode_bits(raw: rustix::fs::RawMode) -> u32 {
        u32::from(raw)
    }

    #[allow(clippy::unnecessary_cast)]
    fn raw_mode(mode: u32) -> Mode {
        Mode::from_raw_mode((mode & 0o7777) as rustix::fs::RawMode)
    }

    /// Flush the entries of a directory, and warn where that fails: the change is made, and the
    /// flush decides only whether a power failure in the next moment loses it.
    fn flush(directory: &OwnedFd, shown: &Path) {
        if let Err(errno) = file_io::sync::full(directory) {
            tracing::warn!(
                directory = %shown.display(),
                error = %std::io::Error::from(errno),
                "could not flush the directory; the change is made, and a power failure can \
                 still lose it"
            );
        }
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

    /// Whether a disk or a kernel says with `errno` that it does not offer the step at all.
    fn not_offered(errno: Errno) -> bool {
        errno == Errno::INVAL
            || errno == Errno::NOSYS
            || errno == Errno::NOTSUP
            || errno == Errno::OPNOTSUPP
    }

    /// What the temporary name of a write holds once its text is at the name.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Put {
        /// Nothing: no file was taken, or the write looked at the one that it took.
        Alone,
        /// The file that stood at the name.
        Took,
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
            hooks::reached(&normal, Point::Directory);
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
            hooks::reached(&shown, Point::Directory);
            let held = rustix::fs::openat(&self.held, name, DIRECTORY, Mode::empty())
                .map_err(|errno| not_a_directory(self.held.as_fd(), name, &shown, errno))?;
            Self::from_held(held, shown)
        }

        /// [`Directory::open`], with the directory made where nothing is there. A directory this
        /// makes gets [`crate::DIRECTORY_MODE`] whatever the umask is, and this directory is
        /// flushed so its new entry survives a power failure.
        pub(crate) fn open_or_make(&self, name: &OsStr) -> Result<Self, Refused> {
            match self.open(name) {
                Err(Refused::Missing(_)) => {}
                other => return other,
            }
            let mode = raw_mode(crate::DIRECTORY_MODE);
            match rustix::fs::mkdirat(&self.held, name, mode) {
                Ok(()) => {
                    let made = self.open(name)?;
                    rustix::fs::fchmod(&made.held, mode).map_err(|errno| io(&made.shown, errno))?;
                    flush(&self.held, &self.shown);
                    Ok(made)
                }
                Err(Errno::EXIST) => self.open(name),
                Err(errno) => Err(io(&self.shown.join(name), errno)),
            }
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
            hooks::reached(&shown, Point::File);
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
            hooks::reached(&self.shown, Point::Listed);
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
            hooks::reached(&self.shown, Point::Listed);
            let stat = rustix::fs::fstat(&self.held).map_err(|errno| io(&self.shown, errno))?;
            match self.listed.get() {
                Some(listed) if listed != stamp(&stat) => Err(Refused::Changed(self.shown.clone())),
                _ => Ok(()),
            }
        }

        /// Replace `name` in this directory with `contents`, all or nothing: a temporary file
        /// beside it, under a name nobody can guess, made fresh and never through a link,
        /// flushed, renamed over the name, and the directory flushed. The name is looked at after
        /// the rename, and must name the temporary that was written, or the write is refused. The
        /// mode is `mode`, narrowed to that of a regular file already there.
        ///
        /// The temporary and the file at the name change places in one step, so the file that the
        /// write took is there to read under the temporary name, whenever somebody saved it. `keep`
        /// gets its bytes, and only then does it go ([`Directory::let_go`]).
        ///
        /// The look after the rename finds a temporary that somebody replaced, and it cannot undo
        /// the rename: what they put there is published. It does not try. A writer who can replace
        /// the temporary in this directory can write the file itself, so a restore would protect
        /// nothing, and the refusal says the write was not this one.
        pub(crate) fn replace_file(
            &self,
            name: &OsStr,
            contents: &[u8],
            mode: u32,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            let shown = self.shown.join(name);
            let mode = match rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                    mode_bits(stat.st_mode) & 0o777 & mode
                }
                _ => mode,
            };
            hooks::reached(&shown, Point::File);
            let (temporary, fresh) = self.written_beside(name, contents, mode)?;
            hooks::reached(&shown, Point::Renaming);
            let let_go = match self.put(&temporary, name, limit, keep) {
                // The temporary name holds the text of this write still, or nothing.
                Err(refused) => {
                    let _ = rustix::fs::unlinkat(&self.held, &temporary, AtFlags::empty());
                    return Err(refused);
                }
                Ok(Put::Alone) => Ok(()),
                Ok(Put::Took) => self.let_go(&temporary, name, limit, keep),
            };
            let published = self.published(name, &fresh);
            // Past the rename the file holds the bytes, so a flush that fails warns, as
            // `file_io::atomic::write_bytes` does.
            flush(&self.held, &self.shown);
            match let_go {
                Ok(()) => published,
                Err(refused) => Err(refused.after(published.is_ok())),
            }
        }

        /// Write `contents` to `name` in this directory, and only where nothing is there. `false`
        /// is a name that something holds by now, which stays as it is, within what the disk offers
        /// ([`Directory::place_new`]). A disk that takes no hard link gets the file too.
        pub(crate) fn create_new(
            &self,
            name: &OsStr,
            contents: &[u8],
            mode: u32,
        ) -> Result<bool, Refused> {
            let shown = self.shown.join(name);
            hooks::reached(&shown, Point::File);
            let (temporary, fresh) = self.written_beside(name, contents, mode)?;
            hooks::reached(&shown, Point::Placing);
            if let Err(errno) = self.place_new(&temporary, name) {
                let _ = rustix::fs::unlinkat(&self.held, &temporary, AtFlags::empty());
                return match errno {
                    Errno::EXIST => Ok(false),
                    errno => Err(io(&shown, errno)),
                };
            }
            self.published(name, &fresh)?;
            flush(&self.held, &self.shown);
            Ok(true)
        }

        /// A new file with `contents` under a hidden name beside `name`, flushed, with that name.
        fn written_beside(
            &self,
            name: &OsStr,
            contents: &[u8],
            mode: u32,
        ) -> Result<(OsString, std::fs::File), Refused> {
            let shown = self.shown.join(name);
            let temporary = hidden_beside(name);
            let fresh = rustix::fs::openat(
                &self.held,
                &temporary,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                raw_mode(mode),
            )
            .map_err(|errno| io(&shown, errno))?;
            let mut fresh = std::fs::File::from(fresh);
            if let Err(error) = fresh.write_all(contents).and_then(|()| fresh.sync_all()) {
                let _ = rustix::fs::unlinkat(&self.held, &temporary, AtFlags::empty());
                return Err(Refused::Io(shown, error));
            }
            Ok((temporary, fresh))
        }

        /// `name` names the file `wrote`, or the write is refused.
        fn published(&self, name: &OsStr, wrote: &std::fs::File) -> Result<(), Refused> {
            let there = rustix::fs::statat(&self.held, name, AtFlags::SYMLINK_NOFOLLOW);
            match (there, rustix::fs::fstat(wrote)) {
                (Ok(there), Ok(wrote)) if id(&there) == id(&wrote) => Ok(()),
                _ => Err(Refused::Changed(self.shown.join(name))),
            }
        }

        /// Put the file `temporary` at `name`, and say what the temporary name holds after it.
        fn put(
            &self,
            temporary: &OsStr,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<Put, Refused> {
            let shown = self.shown.join(name);
            for _ in 0..TRIES {
                match self.exchange(temporary, name) {
                    Ok(()) => return Ok(Put::Took),
                    // Nothing is at the name. A file that arrives now is not written over: it is
                    // there for the next exchange.
                    Err(Errno::NOENT) => {
                        hooks::reached(&shown, Point::Placing);
                        match self.place_new(temporary, name) {
                            Ok(()) => return Ok(Put::Alone),
                            Err(Errno::EXIST) => {}
                            Err(errno) => return Err(io(&shown, errno)),
                        }
                    }
                    Err(errno) if not_offered(errno) => {
                        return self
                            .put_after_a_look(temporary, name, limit, keep)
                            .map(|()| Put::Alone);
                    }
                    Err(errno) => return Err(io(&shown, errno)),
                }
            }
            Err(Refused::Changed(shown))
        }

        /// Let two names of this directory change places, in one step.
        fn exchange(&self, one: &OsStr, other: &OsStr) -> Result<(), Errno> {
            if hooks::no_exchange() {
                return Err(Errno::OPNOTSUPP);
            }
            rustix::fs::renameat_with(&self.held, one, &self.held, other, RenameFlags::EXCHANGE)
        }

        /// Give the file `from` the name `to`, where nothing is: a name that is taken is `EXIST`. By a
        /// hard link, then by a rename that refuses a taken name, so nothing is written over. A disk
        /// that offers neither gets a last look and the plain rename, which is all that it has. A
        /// file that arrives between those two is lost there.
        fn place_new(&self, from: &OsStr, to: &OsStr) -> Result<(), Errno> {
            let linked = match hooks::no_links() {
                true => Err(Errno::PERM),
                false => rustix::fs::linkat(&self.held, from, &self.held, to, AtFlags::empty()),
            };
            match linked {
                // The file has its name. A hidden name that stays is for the next start.
                Ok(()) => {
                    let _ = rustix::fs::unlinkat(&self.held, from, AtFlags::empty());
                    return Ok(());
                }
                Err(errno) if errno == Errno::PERM || not_offered(errno) => {}
                Err(errno) => return Err(errno),
            }
            let renamed = match hooks::no_exchange() {
                true => Err(Errno::OPNOTSUPP),
                false => rustix::fs::renameat_with(
                    &self.held,
                    from,
                    &self.held,
                    to,
                    RenameFlags::NOREPLACE,
                ),
            };
            match renamed {
                Err(errno) if not_offered(errno) => {}
                done => return done,
            }
            self.say_what_the_disk_can_lose();
            match rustix::fs::statat(&self.held, to, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Err(Errno::EXIST),
                Err(Errno::NOENT) => rustix::fs::renameat(&self.held, from, &self.held, to),
                Err(errno) => Err(errno),
            }
        }

        /// Say once that a disk with no step for two names can lose a save.
        fn say_what_the_disk_can_lose(&self) {
            if hooks::first_without_exchange() {
                tracing::warn!(
                    directory = %self.shown.display(),
                    "the disk of the configuration cannot exchange two files in one step, so a \
                     save in the very moment that the server writes the same file can be lost"
                );
            }
        }

        /// Rename `temporary` over `name` on a disk that cannot exchange two names, right after a
        /// look that found nothing new there. A save between that look and the rename is lost: such
        /// a disk has no step that takes a file away and keeps it. A refusal instead stops every
        /// change of the configuration there.
        fn put_after_a_look(
            &self,
            temporary: &OsStr,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            self.say_what_the_disk_can_lose();
            let shown = self.shown.join(name);
            let mut known: Option<Vec<u8>> = None;
            for _ in 0..TRIES {
                let there = match self.read_file(name, limit) {
                    Ok(there) => there,
                    Err(Refused::Missing(_)) => {
                        hooks::reached(&shown, Point::Placing);
                        match self.place_new(temporary, name) {
                            Ok(()) => return Ok(()),
                            Err(Errno::EXIST) => continue,
                            Err(errno) => return Err(io(&shown, errno)),
                        }
                    }
                    Err(refused) => return Err(refused),
                };
                // The copy of a new text took its time, so the name is looked at once more.
                if known.as_ref() == Some(&there) {
                    hooks::reached(&shown, Point::Overwriting);
                    return rustix::fs::renameat(&self.held, temporary, &self.held, name)
                        .map_err(|errno| io(&shown, errno));
                }
                keep(&there).map_err(|why| Refused::Unkept {
                    path: shown.clone(),
                    left: shown.clone(),
                    done: false,
                    why: Box::new(why),
                })?;
                known = Some(there);
            }
            Err(Refused::Changed(shown))
        }

        /// Delete the file `taken`, which a write or a removal took away from `name`, once `keep`
        /// had its bytes. Where they cannot be kept, or `taken` is no regular file, it stays under
        /// its hidden name, and the refusal says where.
        ///
        /// An editor that opened the file before can still write into it, and one can put another
        /// file at the hidden name. So the file is read again by its name after `keep`, and it goes
        /// only where it holds the bytes that `keep` had and the name still names it. Its times say less: the clock of a
        /// filesystem can stand still for some milliseconds, and a program can set the time of the
        /// last write back. What comes after the last read into the file, or after the last look at
        /// the name, is lost. No call closes that.
        fn let_go(
            &self,
            taken: &OsStr,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            let shown = self.shown.join(name);
            let left = self.shown.join(taken);
            let unkept = |why: ConfigError| Refused::Unkept {
                path: shown.clone(),
                left: left.clone(),
                done: true,
                why: Box::new(why),
            };
            let mut known: Option<Vec<u8>> = None;
            for _ in 0..TRIES {
                let read = self.open_file(taken).and_then(|file| {
                    let opened = rustix::fs::fstat(&file).map_err(|errno| io(&left, errno))?;
                    Ok((super::read_bounded(file, &left, limit)?, id(&opened)))
                });
                let (bytes, opened) = match read {
                    Ok(read) => read,
                    // Somebody took the hidden file away, so nothing is left to delete.
                    Err(Refused::Missing(_)) if known.is_some() => return Ok(()),
                    Err(refused) => return Err(unkept(refused.into_config("configuration"))),
                };
                if known.as_ref() == Some(&bytes) {
                    hooks::reached(&shown, Point::Deleting);
                    let named = rustix::fs::statat(&self.held, taken, AtFlags::SYMLINK_NOFOLLOW);
                    if !named.is_ok_and(|named| id(&named) == opened) {
                        continue;
                    }
                    if let Err(errno) = rustix::fs::unlinkat(&self.held, taken, AtFlags::empty()) {
                        tracing::warn!(
                            file = %left.display(),
                            error = %std::io::Error::from(errno),
                            "could not delete a file whose text is kept. The next start deletes it"
                        );
                    }
                    return Ok(());
                }
                keep(&bytes).map_err(unkept)?;
                hooks::reached(&shown, Point::Judged);
                known = Some(bytes);
            }
            Err(unkept(
                Refused::Changed(left.clone()).into_config("configuration"),
            ))
        }

        /// Take the file `name` away from this directory, give its bytes to `keep`, and delete it.
        /// It moves to a hidden name first, in one step, so a save right before that step is the
        /// file that `keep` gets.
        pub(crate) fn remove_file(
            &self,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            let shown = self.shown.join(name);
            let taken = hidden_beside(name);
            hooks::reached(&shown, Point::Taking);
            match rustix::fs::renameat_with(
                &self.held,
                name,
                &self.held,
                &taken,
                RenameFlags::NOREPLACE,
            ) {
                Err(errno) if not_offered(errno) => {
                    rustix::fs::renameat(&self.held, name, &self.held, &taken)
                }
                done => done,
            }
            .map_err(|errno| io(&shown, errno))?;
            let let_go = self.let_go(&taken, name, limit, keep);
            flush(&self.held, &self.shown);
            let_go
        }

        /// Give the bytes of the file `taken` to `keep` and delete it. It is what a stop left of a
        /// write or a removal of `name`. Where the bytes cannot be kept, it stays under the name
        /// that it has, for the next start.
        pub(crate) fn settle_file(
            &self,
            taken: &OsStr,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            self.let_go(taken, name, limit, keep)?;
            flush(&self.held, &self.shown);
            Ok(())
        }

        /// Write `contents` under the first name of `names` that nothing holds, and never over
        /// anything already there. A name that holds anything, a link or a dangling link too, is
        /// taken and is not followed. `None` where every name is taken.
        ///
        /// The bytes go once into a temporary under a name nobody can guess, made fresh, given
        /// `mode` through its descriptor whatever the umask is, and flushed. Each name is then
        /// tried with a hard link to the temporary, which the kernel refuses where the name holds
        /// anything, so two writers never take one name and a copy appears whole or not at all.
        /// The name is looked at after the link and must hold the temporary that was written. The
        /// temporary goes in every case. The directory is flushed after the link, and a flush that
        /// fails is a refusal: the caller is about to destroy what this copies, and a copy whose
        /// name a power failure can lose is not yet a copy. The name stays where it was published.
        pub(crate) fn create_file(
            &self,
            names: impl IntoIterator<Item = OsString>,
            contents: &[u8],
            mode: u32,
        ) -> Result<Option<OsString>, Refused> {
            let temporary = format!(".{}.{:016x}.tmp", std::process::id(), rand::random::<u64>());
            let shown = self.shown.join(&temporary);
            let fresh = rustix::fs::openat(
                &self.held,
                temporary.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                raw_mode(mode),
            )
            .map_err(|errno| io(&shown, errno))?;
            let mut fresh = std::fs::File::from(fresh);
            let published = rustix::fs::fchmod(&fresh, raw_mode(mode))
                .map_err(|errno| io(&shown, errno))
                .and_then(|()| {
                    fresh
                        .write_all(contents)
                        .and_then(|()| fresh.sync_all())
                        .map_err(|error| Refused::Io(shown.clone(), error))
                })
                .and_then(|()| self.publish(temporary.as_str(), &fresh, names));
            let _ = rustix::fs::unlinkat(&self.held, temporary.as_str(), AtFlags::empty());
            let Some(name) = published? else {
                return Ok(None);
            };
            self.sync()?;
            Ok(Some(name))
        }

        /// Flush the entries of this directory, and refuse where that fails: for a caller that
        /// destroys something once the entry is durable, where [`flush`] only warns.
        pub(crate) fn sync(&self) -> Result<(), Refused> {
            let synced = match hooks::sync_fails() {
                // What a file system gives that stopped after a fault of the disk.
                true => Err(Errno::ROFS),
                false => file_io::sync::full(&self.held),
            };
            synced.map_err(|errno| io(&self.shown, errno))
        }

        /// Link `temporary`, which `file` holds, under the first name of `names` that is free.
        fn publish(
            &self,
            temporary: &str,
            file: &std::fs::File,
            names: impl IntoIterator<Item = OsString>,
        ) -> Result<Option<OsString>, Refused> {
            for name in names {
                let shown = self.shown.join(&name);
                hooks::reached(&shown, Point::File);
                match rustix::fs::linkat(&self.held, temporary, &self.held, &name, AtFlags::empty())
                {
                    Ok(()) => {}
                    Err(Errno::EXIST) => continue,
                    Err(errno) => return Err(io(&shown, errno)),
                }
                hooks::reached(&shown, Point::Linked);
                let linked = rustix::fs::statat(&self.held, &name, AtFlags::SYMLINK_NOFOLLOW);
                let wrote = rustix::fs::fstat(file);
                return match (linked, wrote) {
                    (Ok(linked), Ok(wrote)) if id(&linked) == id(&wrote) => Ok(Some(name)),
                    _ => Err(Refused::Changed(shown)),
                };
            }
            Ok(None)
        }

        /// Make `target` a hard link to `name` in this directory, without following a link at
        /// `name`, and only where the link names `file`: the name is looked up again by the link,
        /// so a file swapped in since `file` opened is unlinked again and refused.
        pub(crate) fn link_to(
            &self,
            name: &OsStr,
            file: &std::fs::File,
            target: &Path,
        ) -> Result<(), Refused> {
            let shown = self.shown.join(name);
            hooks::reached(&shown, Point::File);
            rustix::fs::linkat(&self.held, name, rustix::fs::CWD, target, AtFlags::empty())
                .map_err(|errno| io(&shown, errno))?;
            let linked = rustix::fs::statat(rustix::fs::CWD, target, AtFlags::SYMLINK_NOFOLLOW);
            let opened = rustix::fs::fstat(file);
            match (linked, opened) {
                (Ok(linked), Ok(opened)) if id(&linked) == id(&opened) => Ok(()),
                _ => {
                    let _ = rustix::fs::unlinkat(rustix::fs::CWD, target, AtFlags::empty());
                    Err(Refused::Changed(shown))
                }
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

    use super::{Keep, Kind, Point, Refused, hooks};

    fn io(path: &Path, error: std::io::Error) -> Refused {
        match error.kind() {
            std::io::ErrorKind::NotFound => Refused::Missing(path.to_path_buf()),
            _ => Refused::Io(path.to_path_buf(), error),
        }
    }

    fn directory(path: PathBuf) -> Result<Directory, Refused> {
        hooks::reached(&path, Point::Directory);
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

        pub(crate) fn open_or_make(&self, name: &OsStr) -> Result<Self, Refused> {
            match self.open(name) {
                Err(Refused::Missing(_)) => {}
                other => return other,
            }
            let path = self.shown.join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => self.open(name),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => self.open(name),
                Err(error) => Err(io(&path, error)),
            }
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
            hooks::reached(&path, Point::File);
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
            hooks::reached(&self.shown, Point::Listed);
            match above.kind(name) {
                Ok(Kind::Directory) => Ok(()),
                Ok(Kind::Link) => Err(Refused::Link(self.shown.clone())),
                Ok(_) | Err(Refused::Missing(_)) => Err(Refused::Changed(self.shown.clone())),
                Err(other) => Err(other),
            }
        }

        /// Without a descriptor there are no times to compare.
        pub(crate) fn still_listed(&self) -> Result<(), Refused> {
            hooks::reached(&self.shown, Point::Listed);
            Ok(())
        }

        pub(crate) fn replace_file(
            &self,
            name: &OsStr,
            contents: &[u8],
            mode: u32,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            let path = self.shown.join(name);
            hooks::reached(&path, Point::File);
            self.keep_first(name, limit, keep)?;
            crate::atomic::write_bytes(&path, contents, mode)
                .map_err(|error| Refused::Io(path, std::io::Error::other(error.problem)))
        }

        /// Give `keep` what is at `name`. Without a descriptor nothing takes a file away in one
        /// step, so this looks right before the write or the removal.
        fn keep_first(&self, name: &OsStr, limit: u64, keep: &mut Keep<'_>) -> Result<(), Refused> {
            let path = self.shown.join(name);
            match self.read_file(name, limit) {
                Ok(there) => keep(&there).map_err(|why| Refused::Unkept {
                    path: path.clone(),
                    left: path,
                    done: false,
                    why: Box::new(why),
                }),
                Err(Refused::Missing(_)) => Ok(()),
                Err(refused) => Err(refused),
            }
        }

        pub(crate) fn remove_file(
            &self,
            name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            self.keep_first(name, limit, keep)?;
            self.remove(name)
        }

        pub(crate) fn settle_file(
            &self,
            taken: &OsStr,
            _name: &OsStr,
            limit: u64,
            keep: &mut Keep<'_>,
        ) -> Result<(), Refused> {
            self.remove_file(taken, limit, keep)
        }

        pub(crate) fn create_new(
            &self,
            name: &OsStr,
            contents: &[u8],
            mode: u32,
        ) -> Result<bool, Refused> {
            self.create_file([name.to_os_string()], contents, mode)
                .map(|made| made.is_some())
        }

        fn remove(&self, name: &OsStr) -> Result<(), Refused> {
            let path = self.shown.join(name);
            hooks::reached(&path, Point::File);
            std::fs::remove_file(&path).map_err(|error| io(&path, error))
        }

        /// Without a descriptor to flush, nothing is flushed.
        pub(crate) fn sync(&self) -> Result<(), Refused> {
            Ok(())
        }

        /// Without a descriptor, the temporary is made and linked by the path. A hard link still
        /// never replaces a name, so two writers never take one.
        pub(crate) fn create_file(
            &self,
            names: impl IntoIterator<Item = OsString>,
            contents: &[u8],
            mode: u32,
        ) -> Result<Option<OsString>, Refused> {
            let temporary = self.shown.join(format!(
                ".{}.{:016x}.tmp",
                std::process::id(),
                rand::random::<u64>()
            ));
            crate::atomic::write_bytes(&temporary, contents, mode).map_err(|error| {
                Refused::Io(temporary.clone(), std::io::Error::other(error.problem))
            })?;
            let mut found = Ok(None);
            for name in names {
                let path = self.shown.join(&name);
                hooks::reached(&path, Point::File);
                match std::fs::hard_link(&temporary, &path) {
                    Ok(()) => {
                        found = Ok(Some(name));
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        found = Err(io(&path, error));
                        break;
                    }
                }
            }
            let _ = std::fs::remove_file(&temporary);
            found
        }

        /// Without a descriptor to compare, the link is made by the path.
        pub(crate) fn link_to(
            &self,
            name: &OsStr,
            _file: &std::fs::File,
            target: &Path,
        ) -> Result<(), Refused> {
            let path = self.shown.join(name);
            hooks::reached(&path, Point::File);
            std::fs::hard_link(&path, target).map_err(|error| io(&path, error))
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
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{Directory, Point, Refused, hook, parent_of, read_below};
    use super::{remove_below, write_below};

    /// More bytes than a file of these tests holds.
    const MOST: u64 = 1024;

    /// A caller that knows every text, so nothing is copied.
    fn known(_: &[u8]) -> Result<(), settings::error::ConfigError> {
        Ok(())
    }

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

    /// A write whose directory is moved away between the open of the directory and the write of
    /// the file is refused, whether a link or a fresh directory takes its name, and the target of
    /// the link is left as it was. The bytes land in the directory that was moved, which nobody
    /// reads at the path. A write by the path wrote `outside`, and one that did not look at the
    /// names again reported the write done.
    #[test]
    fn a_write_into_a_directory_moved_away_is_refused() {
        for linked in [true, false] {
            let (dir, root, outside) = tree();
            let at = root.join("zones/home");
            let moved = dir.path().join("moved");
            let _hooked = {
                let (at, outside, moved) = (at.clone(), outside.clone(), moved.clone());
                hook(move |path, point| {
                    if path == at.join("records.zone") && point == Point::File && !moved.exists() {
                        if linked {
                            swap(&at, &moved, &outside);
                        } else {
                            std::fs::rename(&at, &moved).unwrap();
                            std::fs::create_dir(&at).unwrap();
                        }
                    }
                })
            };
            let done = write_below(
                &root,
                Path::new("zones/home/records.zone"),
                b"new\n",
                0o640,
                MOST,
                &mut known,
            );
            match (linked, done) {
                (true, Err(Refused::Link(path))) | (false, Err(Refused::Changed(path))) => {
                    assert_eq!(path, at);
                }
                (_, other) => panic!("linked {linked}: the write was not refused: {other:?}"),
            }
            assert_eq!(
                std::fs::read(outside.join("records.zone")).unwrap(),
                b"outside\n"
            );
            assert_eq!(std::fs::read(moved.join("records.zone")).unwrap(), b"new\n");
        }
    }

    /// A temporary file replaced after its flush and before its rename is published by the rename,
    /// and the look at the name afterwards refuses the write. Without that look the write said it
    /// put the bytes there.
    #[test]
    fn a_temporary_replaced_before_its_rename_is_refused() {
        let (_dir, root, _) = tree();
        let home = root.join("zones/home");
        let _hooked = {
            let home = home.clone();
            hook(move |path, point| {
                if point == Point::Renaming && path == home.join("records.zone") {
                    for entry in std::fs::read_dir(&home).unwrap() {
                        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                        if name.starts_with(".records.zone.") && name.ends_with(".tmp") {
                            std::fs::remove_file(home.join(&name)).unwrap();
                            std::fs::write(home.join(&name), "intruder\n").unwrap();
                        }
                    }
                }
            })
        };
        match write_below(
            &root,
            Path::new("zones/home/records.zone"),
            b"new\n",
            0o640,
            MOST,
            &mut known,
        ) {
            Err(Refused::Changed(path)) => assert_eq!(path, home.join("records.zone")),
            other => panic!("a replaced temporary was published as the write: {other:?}"),
        }
        // The rename published what took the place of the temporary, and the write does not undo
        // it: the writer who replaced the temporary can write the file itself.
        assert_eq!(
            std::fs::read(home.join("records.zone")).unwrap(),
            b"intruder\n"
        );
    }

    /// A directory that a write makes is `0750` whatever the umask is. The check runs in a child
    /// process under umask `077`, where `mkdir` alone gives `0700`, so it holds the `fchmod`. The
    /// child writes a mark, so a child that ran no test fails the parent.
    #[test]
    fn a_made_directory_is_0750_under_any_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        if let Some(mark) = std::env::var_os("TADORU_WALK_MODE_MARK") {
            let (_dir, root, _) = tree();
            write_below(
                &root,
                Path::new("zones/lab/zone.toml"),
                b"x\n",
                0o640,
                MOST,
                &mut known,
            )
            .unwrap();
            let made = std::fs::metadata(root.join("zones/lab")).unwrap();
            assert_eq!(made.permissions().mode() & 0o777, 0o750);
            std::fs::write(mark, "ran\n").unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("umask 077 && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet")
            .arg(std::env::current_exe().unwrap())
            .arg("walk::tests::a_made_directory_is_0750_under_any_umask")
            .env("TADORU_WALK_MODE_MARK", &mark)
            .status()
            .unwrap();
        assert!(status.success(), "the child said {status}");
        assert!(mark.exists(), "the child ran no test");
    }

    /// A write makes the directories it needs with `0750` and keeps a file mode narrower than the
    /// one asked for. A link at the name of a removal is moved to a hidden name and deleted by
    /// nobody, and its target stays.
    #[test]
    fn a_write_makes_its_directories_keeps_a_narrow_mode_and_a_removal_keeps_link_targets() {
        let (_dir, root, outside) = tree();
        write_below(
            &root,
            Path::new("zones/lab/zone.toml"),
            b"name = \"lab\"\n",
            0o640,
            MOST,
            &mut known,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(root.join("zones/lab/zone.toml")).unwrap(),
            b"name = \"lab\"\n"
        );
        let made = std::fs::metadata(root.join("zones/lab")).unwrap();
        assert_eq!(made.permissions().mode() & 0o777, 0o750);

        let file = root.join("zones/home/records.zone");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_below(
            &root,
            Path::new("zones/home/records.zone"),
            b"again\n",
            0o640,
            MOST,
            &mut known,
        )
        .unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let link = root.join("zones/home/linked.zone");
        symlink(outside.join("records.zone"), &link).unwrap();
        match remove_below(&root, Path::new("zones/home/linked.zone"), MOST, &mut known) {
            Err(Refused::Unkept { path, left, .. }) => {
                assert_eq!(path, link);
                assert_eq!(
                    std::fs::read_link(left).unwrap(),
                    outside.join("records.zone")
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the link is still there"
        );
        assert_eq!(
            std::fs::read(outside.join("records.zone")).unwrap(),
            b"outside\n"
        );
    }

    /// A hard link to a file whose name was given to another file after the open is refused and
    /// taken away again, so the target never names an inode that nobody read. The file that came
    /// in keeps its one name.
    #[test]
    fn a_link_to_a_file_replaced_after_its_open_is_refused() {
        use std::os::unix::fs::MetadataExt as _;
        let (dir, root, _) = tree();
        let (held, name) = parent_of(&root, Path::new("zones/home/records.zone")).unwrap();
        let file = held.open_file(&name).unwrap();
        let source = root.join("zones/home/records.zone");
        let _hooked = {
            let source = source.clone();
            hook(move |path, point| {
                if point == Point::File && path == source {
                    std::fs::remove_file(&source).unwrap();
                    std::fs::write(&source, "inside\n").unwrap();
                }
            })
        };
        let target = dir.path().join("linked.zone");
        match held.link_to(&name, &file, &target) {
            Err(Refused::Changed(path)) => assert_eq!(path, source),
            other => panic!("the link to another inode stood: {other:?}"),
        }
        assert!(
            std::fs::symlink_metadata(&target).is_err(),
            "the link is still there"
        );
        assert_eq!(std::fs::metadata(&source).unwrap().nlink(), 1);
    }

    /// The names `a`, `a.1` and `a.2`, as a caller of [`Directory::create_file`] gives them.
    fn names() -> Vec<std::ffi::OsString> {
        ["a", "a.1", "a.2"].into_iter().map(Into::into).collect()
    }

    /// The names in `directory`, sorted.
    fn listed(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A new file takes the first name that holds nothing, and replaces nothing on the way: a file
    /// at `a` keeps its bytes, and a dangling link at `a.1` stays a link whose target was never
    /// made. No temporary is left. An open with `O_CREAT` and no `O_EXCL` followed the link and
    /// made its target, and a rename replaced `a`.
    #[test]
    fn a_new_file_takes_the_first_free_name_and_replaces_nothing() {
        let (dir, root, _) = tree();
        std::fs::write(root.join("a"), "theirs\n").unwrap();
        let target = dir.path().join("made-through-the-link");
        symlink(&target, root.join("a.1")).unwrap();
        let held = Directory::root(&root).unwrap();
        let name = held.create_file(names(), b"mine\n", 0o640).unwrap();
        assert_eq!(name.as_deref(), Some(OsStr::new("a.2")));
        assert_eq!(std::fs::read(root.join("a")).unwrap(), b"theirs\n");
        assert!(
            std::fs::symlink_metadata(root.join("a.1"))
                .unwrap()
                .is_symlink()
        );
        assert!(!target.exists(), "the link was followed");
        assert_eq!(std::fs::read(root.join("a.2")).unwrap(), b"mine\n");
        assert_eq!(listed(&root), ["a", "a.1", "a.2", "zones"]);
    }

    /// Where every name is taken, nothing is written and no temporary is left. Without the
    /// removal of the temporary, a hidden file stays.
    #[test]
    fn every_name_taken_is_none_and_leaves_no_temporary() {
        let (_dir, root, _) = tree();
        for name in names() {
            std::fs::write(root.join(name), "theirs\n").unwrap();
        }
        let held = Directory::root(&root).unwrap();
        assert_eq!(held.create_file(names(), b"mine\n", 0o640).unwrap(), None);
        assert_eq!(listed(&root), ["a", "a.1", "a.2", "zones"]);
        for name in names() {
            assert_eq!(std::fs::read(root.join(name)).unwrap(), b"theirs\n");
        }
    }

    /// A name that another writer takes between the look and the write is skipped, and keeps the
    /// bytes of that writer. The other writer is a hook at the step of `a`, right before the link.
    /// A look and then a rename wrote over it.
    #[test]
    fn a_name_taken_between_two_tries_is_skipped() {
        let (_dir, root, _) = tree();
        let first = root.join("a");
        let taken = first.clone();
        let _hooked = hook(move |path, point| {
            if point == Point::File && path == taken && !taken.exists() {
                std::fs::write(&taken, "theirs\n").unwrap();
            }
        });
        let held = Directory::root(&root).unwrap();
        let name = held.create_file(names(), b"mine\n", 0o640).unwrap();
        assert_eq!(name.as_deref(), Some(OsStr::new("a.1")));
        assert_eq!(std::fs::read(&first).unwrap(), b"theirs\n");
        assert_eq!(std::fs::read(root.join("a.1")).unwrap(), b"mine\n");
    }

    /// A sync of the directory that fails after the link is a refusal, beside a control whose sync
    /// works. The name stays where it was published. A flush that only warned answered `Some`.
    #[test]
    fn a_sync_that_fails_after_the_link_is_a_refusal() {
        let (_dir, root, _) = tree();
        let held = Directory::root(&root).unwrap();
        super::fail_next_sync();
        match held.create_file(names(), b"mine\n", 0o640) {
            Err(Refused::Io(path, _)) => assert_eq!(path, root),
            other => panic!("not a refused sync: {other:?}"),
        }
        assert_eq!(std::fs::read(root.join("a")).unwrap(), b"mine\n");
        let control = held.create_file(names(), b"again\n", 0o640).unwrap();
        assert_eq!(control.as_deref(), Some(OsStr::new("a.1")));
    }

    /// A new file is `0640` whatever the umask is. The check runs in a child process under umask
    /// `077`, where the open alone gives `0600`, so it holds the `fchmod`. The child writes a mark,
    /// so a child that ran no test fails the parent.
    #[test]
    fn a_new_file_has_its_mode_under_any_umask() {
        if let Some(mark) = std::env::var_os("TADORU_WALK_CREATE_MARK") {
            let (_dir, root, _) = tree();
            let held = Directory::root(&root).unwrap();
            held.create_file(names(), b"mine\n", 0o640).unwrap();
            let made = std::fs::metadata(root.join("a")).unwrap();
            assert_eq!(made.permissions().mode() & 0o777, 0o640);
            std::fs::write(mark, "ran\n").unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("mark");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("umask 077 && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet")
            .arg(std::env::current_exe().unwrap())
            .arg("walk::tests::a_new_file_has_its_mode_under_any_umask")
            .env("TADORU_WALK_CREATE_MARK", &mark)
            .status()
            .unwrap();
        assert!(status.success(), "the child said {status}");
        assert!(mark.exists(), "the child ran no test");
    }
}
