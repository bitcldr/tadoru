//! The backup of the tree of the query log: the lock of the month files, the copy of the tree under
//! the holds of a backup, the names that an archive can hold, and the redactions of the target of a
//! restore.
//!
//! `rollups.lock` at the top of the tree orders the month files against a backup. The writer holds
//! it shared with no wait for each seal, and for each pass over the owed days. A backup holds it
//! exclusive for the few milliseconds of the cut: the list of the month files and their sizes. A
//! busy lock never makes the writer wait. Its close goes again soon, and the intake goes on.
//!
//! The copy runs under a shared hold of `prune.lock` from its first open to its end. Each rename,
//! delete and set aside of the writer takes that lock exclusive with no wait, so none comes during
//! the copy. The month files go up to their sizes at the cut, then the segments, the open one last.
//! So no seal of the copy covers a frame that its segments lack.

use std::io::{self, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::frame::{self, After, Before, Body, Budget, State};
use crate::part::Redaction;
use crate::rollup::parse_month;
use crate::segment::Place;

mod staged;

#[cfg(test)]
mod copy_tests;
#[cfg(test)]
mod lock_tests;
#[cfg(test)]
mod names_tests;
#[cfg(test)]
mod redact_tests;
#[cfg(test)]
mod staged_tests;
#[cfg(test)]
pub(crate) mod testing;

pub use crate::segment::SET_ASIDE;
pub use staged::{StagedSegments, staged_segments};

/// The name of the tree of the query log in the state root.
pub const TREE: &str = "telemetry";

/// The lock of the month files, at the top of the tree.
pub const ROLLUPS_LOCK: &str = "rollups.lock";

/// The time to the next try of a close after a busy `rollups.lock`.
pub const BUSY_AGAIN: Duration = Duration::from_millis(10);

/// The longest time to the next try of a close that a backup holds back.
pub const BUSY_MOST: Duration = Duration::from_secs(1);

/// The job file of a redaction, at the top of the tree.
pub(crate) const JOB_FILE: &str = "redaction.pending";

/// Whether `name` at the top of the tree is a name of the file of the part of the query log of an
/// earlier build, which kept the part in the tree: the file, its side files and its make. This
/// build keeps the part in the state file, so no backup carries such a name, and none holds a row
/// of the log.
fn is_older_part(name: &str) -> bool {
    name.as_bytes()
        .starts_with(sqlite_base::part::FILE.as_bytes())
}

/// The tries of the copy of the newest segment after the first, where a copy holds damage within
/// its size.
const COPY_AGAIN: usize = 3;

/// The bytes of the start of a segment that the read of its head takes. A head frame is far
/// shorter.
const HEAD_READ: usize = 4096;

/// The open of a file or a folder of the tree: never through a link, and never a wait on a FIFO.
const NO_LINK: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// A name of the tree that does not read.
const NO_READ: &str = "a name of the tree that does not read";

/// An entry that the copy does not trust.
const NOT_TRUSTED: &str = "a link, or no folder or regular file of the owner of the tree";

/// What a file of an archive under `telemetry/` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Segment,
    Month,
    Job,
}

/// The kind of the entry `path` of an archive, a path from the state root, where it is one that
/// an archive can hold under `telemetry/`. None for each other name, as a `.new` file, a file of
/// the part of an earlier build, `set-aside/` and `rollups.lock`.
#[must_use]
pub fn kind_of(path: &str) -> Option<Kind> {
    let rest = path.strip_prefix(TREE)?.strip_prefix('/')?;
    match rest {
        JOB_FILE => Some(Kind::Job),
        _ => match rest.split_once('/') {
            Some(("rollups", name)) => parse_month(name).map(|_| Kind::Month),
            Some(("log", _)) => Place::parse(rest).map(|_| Kind::Segment),
            _ => None,
        },
    }
}

/// The open of the folder at `path`, with no link followed.
fn open_folder(path: &Path) -> rustix::io::Result<OwnedFd> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | NO_LINK,
        Mode::empty(),
    )
}

/// The open of `rollups.lock` in the tree at `tree`, made where it is missing as the user of the
/// server, with mode 0600 whatever the umask. A link at its name, or a file that is no regular file
/// of this user, does not open.
fn open_lock(tree: &Path) -> io::Result<OwnedFd> {
    let root = open_folder(tree)?;
    let file = rustix::fs::openat(
        &root,
        ROLLUPS_LOCK,
        OFlags::RDWR | OFlags::CREATE | NO_LINK,
        Mode::from_raw_mode(0o600),
    )?;
    let stat = rustix::fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != rustix::process::geteuid().as_raw()
    {
        return Err(io::Error::other(
            "is no regular file of the user of the server",
        ));
    }
    if stat.st_mode & 0o7777 != 0o600 {
        rustix::fs::fchmod(&file, Mode::from_raw_mode(0o600))?;
    }
    Ok(file)
}

/// Why `rollups.lock` of the tree at `tree` did not open or lock: its full path, and `error`.
#[must_use]
pub fn lock_failed(tree: &Path, error: &dyn std::fmt::Display) -> String {
    format!("{}: {error}", tree.join(ROLLUPS_LOCK).display())
}

/// Make `rollups.lock` in the tree at `tree` where it is missing, at the start of the writer. So a
/// backup that comes after any start finds it.
///
/// # Errors
///
/// The open or the make of the file that failed.
pub fn make_lock(tree: &Path) -> io::Result<()> {
    open_lock(tree).map(drop)
}

/// The shared hold of `rollups.lock` that a close takes with no wait. It goes at its drop.
#[derive(Debug)]
pub struct MonthsHold {
    _file: OwnedFd,
}

/// What a try of the shared hold found.
#[derive(Debug)]
pub enum Took {
    Held(MonthsHold),
    /// A backup holds the lock exclusive now.
    Busy,
    /// The file does not open or does not lock, for this reason.
    Failed(String),
}

impl MonthsHold {
    /// Try the shared hold of `rollups.lock` in the tree at `tree`, with no wait. The file opens
    /// again at each try, and comes back where it went.
    #[must_use]
    pub fn take(tree: &Path) -> Took {
        let file = match open_lock(tree) {
            Ok(file) => file,
            Err(error) => return Took::Failed(lock_failed(tree, &error)),
        };
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockShared) {
            Ok(()) => Took::Held(Self { _file: file }),
            Err(Errno::WOULDBLOCK) => Took::Busy,
            Err(error) => Took::Failed(lock_failed(tree, &error)),
        }
    }
}

/// The exclusive hold of `rollups.lock` that a backup takes for the cut of the month files.
pub trait CutHold {
    /// Whether the name `rollups.lock` still names the inode that the hold locks.
    ///
    /// # Errors
    ///
    /// The look at the name that failed.
    fn still_named(&self) -> io::Result<bool>;
}

/// The exclusive hold of `rollups.lock` of the tree at `tree`, taken with a wait. The file opens
/// with no make and no link followed, and must be a regular file of the owner of the tree. After
/// the hold, the name must still name the locked inode. None where the file is missing.
///
/// # Errors
///
/// An open, a lock or a look that failed, a file of another kind or owner, or a name that changed
/// while the hold waited.
pub fn hold_cut(tree: &Path) -> Result<Option<CutLock>, CopyError> {
    let at = tree.join(ROLLUPS_LOCK);
    let failed = |source: io::Error| io_error(&at, "the hold of the month files", source);
    let root = open_folder(tree).map_err(|errno| failed(errno.into()))?;
    let owner = rustix::fs::fstat(&root)
        .map_err(|errno| failed(errno.into()))?
        .st_uid;
    let file = match rustix::fs::openat(&root, ROLLUPS_LOCK, OFlags::RDWR | NO_LINK, Mode::empty())
    {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(failed(errno.into())),
    };
    let stat = rustix::fs::fstat(&file).map_err(|errno| failed(errno.into()))?;
    #[cfg(test)]
    hook(Point::LockOpened);
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_uid != owner {
        return Err(CopyError::Untrusted {
            path: at,
            why: "is no regular file of the owner of the tree",
        });
    }
    rustix::fs::flock(&file, FlockOperation::LockExclusive)
        .map_err(|errno| failed(errno.into()))?;
    let lock = CutLock { root, file };
    match lock.still_named() {
        Ok(true) => Ok(Some(lock)),
        Ok(false) => Err(CopyError::LockMoved),
        Err(error) => Err(failed(error)),
    }
}

/// The exclusive hold of [`hold_cut`]. It goes at its drop.
#[derive(Debug)]
pub struct CutLock {
    root: OwnedFd,
    file: OwnedFd,
}

impl CutHold for CutLock {
    fn still_named(&self) -> io::Result<bool> {
        let held = rustix::fs::fstat(&self.file)?;
        match rustix::fs::statat(&self.root, ROLLUPS_LOCK, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) => Ok(named.st_dev == held.st_dev && named.st_ino == held.st_ino),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(errno.into()),
        }
    }
}

/// Why a copy of the tree failed.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("{path}: {step}: {source}")]
    Io {
        path: PathBuf,
        step: &'static str,
        source: io::Error,
    },
    #[error("{path} {why}")]
    Untrusted { path: PathBuf, why: &'static str },
    #[error("{path} holds {read} bytes, short of its {size} bytes at the cut of the month files")]
    Short { path: PathBuf, size: u64, read: u64 },
    #[error(
        "the name rollups.lock changed during the cut of the month files: run the backup again"
    )]
    LockMoved,
    #[error("{0} is missing beside a running server: run the backup again")]
    NoLock(PathBuf),
    #[error("{0}")]
    Hold(String),
}

/// What a copy of the tree did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Copied {
    /// The wall clock at the shared hold of `prune.lock`, in milliseconds since the Unix epoch.
    /// None where the state root holds no tree.
    pub copied_at: Option<i64>,
    /// Each file that the copy staged, by its path from the state root, with its bytes.
    pub files: Vec<(String, u64)>,
    /// Each name of the tree that the copy left out, by its path from the state root, with the
    /// reason.
    pub left_out: Vec<(String, &'static str)>,
    /// A segment that the scan covers, by its path from the state root, where its copy still held
    /// damage within its size after every try. The scan covers the newest segment of the list, and
    /// each one whose head did not read at the list.
    pub damaged: Option<String>,
}

/// A point of a copy where a test runs its hook.
#[cfg(test)]
#[derive(Debug)]
pub(crate) enum Point<'a> {
    /// The order of the month files under the hold of the cut, which the hook can change.
    Order(&'a mut Vec<(i32, u8)>),
    /// After the size read of the month file of this place in the order.
    Size(usize),
    /// After the hold of the cut went, before the first copy.
    Cut,
    /// After the copy of the file at this path below the tree.
    Copied(&'a str),
    /// Inside the copy of the segment at this path below the tree, after half of its bytes.
    Inside(&'a str),
    /// At the look at the entry of this name, with the owner that the look saw, which the hook can
    /// change.
    Owner(&'a str, &'a mut u32),
    /// After the list of the segments, before the copy of the first one.
    Listed,
    /// After the open of the segment at this path below the tree, before the size read of its
    /// copy.
    Opened(&'a str),
    /// In the hold of the cut, after the open of `rollups.lock` and before its lock.
    LockOpened,
}

/// The hook of a copy of the tree, for a test.
#[cfg(test)]
pub(crate) type Hook = Box<dyn FnMut(Point<'_>)>;

#[cfg(test)]
thread_local! {
    /// The hook of the copies of this thread.
    pub(crate) static HOOK: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread at `point`.
#[cfg(test)]
fn hook(point: Point<'_>) {
    HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(point);
        }
    });
}

/// A file of the tree, opened for its copy.
struct Source {
    /// Its path below the tree.
    path: String,
    file: OwnedFd,
    size: u64,
}

/// The folder of the tree in the state root, opened and checked, with its owner: a folder of the
/// user of the server, or of any user where the backup runs as root, with no write for its group
/// or others. None where it is missing.
fn open_tree(root: &Path) -> Result<Option<(OwnedFd, u32)>, CopyError> {
    let path = root.join(TREE);
    let failed = |errno: Errno| io_error(&path, "the open of the tree", errno.into());
    let state = open_folder(root).map_err(failed)?;
    let tree = match rustix::fs::openat(
        &state,
        TREE,
        OFlags::RDONLY | OFlags::DIRECTORY | NO_LINK,
        Mode::empty(),
    ) {
        Ok(tree) => tree,
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(failed(errno)),
    };
    let stat = rustix::fs::fstat(&tree).map_err(failed)?;
    let euid = rustix::process::geteuid();
    if (stat.st_uid != euid.as_raw() && !euid.is_root()) || stat.st_mode & 0o022 != 0 {
        return Err(CopyError::Untrusted {
            path,
            why: "is no folder of the user of the server with no write for others",
        });
    }
    Ok(Some((tree, stat.st_uid)))
}

/// The entries of the folder `at`, at `path`, sorted: each name, or the lossy form of a name that
/// is not UTF-8.
fn names(at: BorrowedFd<'_>, path: &Path) -> Result<Vec<Result<String, String>>, CopyError> {
    let failed = |errno: Errno| io_error(path, "the list of a folder", errno.into());
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(at).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let raw = entry.file_name();
        if raw.to_bytes() == b"." || raw.to_bytes() == b".." {
            continue;
        }
        names.push(
            raw.to_str()
                .map(str::to_owned)
                .map_err(|_| raw.to_string_lossy().into_owned()),
        );
    }
    names.sort_unstable();
    Ok(names)
}

/// What an entry of a folder of the tree is, by a look with no link followed.
#[derive(Clone, Copy)]
enum Looked {
    Folder,
    /// A regular file of the owner of the tree, with its size.
    File(u64),
    /// Anything else: a link, or a file of another kind or of another owner.
    Other,
    Gone,
}

/// What an entry of a folder of the tree is, by `openat` with no link followed.
enum Opened {
    Folder(OwnedFd),
    /// A regular file of the owner of the tree, with its size.
    File(OwnedFd, u64),
    /// Anything else: a link, or a file of another kind or of another owner.
    Other,
    Gone,
}

/// Look at the entry `name` of the folder `at`, at `path`, for the owner `owner` of the tree, with
/// no link followed and nothing opened. So a file of another owner, which this user can lack the
/// right to read, is left out and never opened.
fn look(
    at: BorrowedFd<'_>,
    name: &str,
    owner: u32,
    path: &Path,
) -> Result<(Looked, Option<Stat>), CopyError> {
    let stat = match rustix::fs::statat(at, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return Ok((Looked::Gone, None)),
        Err(errno) => {
            return Err(io_error(
                &path.join(name),
                "the look at a file of the tree",
                errno.into(),
            ));
        }
    };
    #[allow(unused_mut)]
    let mut uid = stat.st_uid;
    #[cfg(test)]
    hook(Point::Owner(name, &mut uid));
    let looked = match FileType::from_raw_mode(stat.st_mode) {
        _ if uid != owner => Looked::Other,
        FileType::Directory => Looked::Folder,
        FileType::RegularFile => Looked::File(u64::try_from(stat.st_size).unwrap_or(0)),
        _ => Looked::Other,
    };
    Ok((looked, Some(stat)))
}

/// Open the entry `name` of the folder `at`, at `path`, for the owner `owner` of the tree: a look
/// first, then the open with no link followed, then the same checks on the descriptor. An entry
/// that another file replaced between the look and the open is left out.
fn open_entry(
    at: BorrowedFd<'_>,
    name: &str,
    owner: u32,
    path: &Path,
) -> Result<Opened, CopyError> {
    let (looked, seen) = look(at, name, owner, path)?;
    let flags = match (looked, &seen) {
        (Looked::Folder, Some(_)) => OFlags::RDONLY | OFlags::DIRECTORY | NO_LINK,
        (Looked::File(_), Some(_)) => OFlags::RDONLY | NO_LINK,
        (Looked::Other, _) => return Ok(Opened::Other),
        (Looked::Gone, _) | (_, None) => return Ok(Opened::Gone),
    };
    let failed = |errno: Errno| {
        io_error(
            &path.join(name),
            "the open of a file of the tree",
            errno.into(),
        )
    };
    let opened = match rustix::fs::openat(at, name, flags, Mode::empty()) {
        Ok(opened) => opened,
        Err(Errno::NOENT) => return Ok(Opened::Gone),
        Err(Errno::LOOP | Errno::NXIO | Errno::NOTDIR) => return Ok(Opened::Other),
        Err(errno) => return Err(failed(errno)),
    };
    let stat = rustix::fs::fstat(&opened).map_err(failed)?;
    let same = seen.is_some_and(|seen| (seen.st_dev, seen.st_ino) == (stat.st_dev, stat.st_ino));
    if stat.st_uid != owner || !same {
        return Ok(Opened::Other);
    }
    Ok(match FileType::from_raw_mode(stat.st_mode) {
        FileType::Directory => Opened::Folder(opened),
        FileType::RegularFile => Opened::File(opened, u64::try_from(stat.st_size).unwrap_or(0)),
        _ => Opened::Other,
    })
}

/// Open the file at `below`, a path below the tree `tree` at `path`, one folder at a time with no
/// link followed, each of the owner `owner`.
fn open_below(
    tree: BorrowedFd<'_>,
    owner: u32,
    path: &Path,
    below: &str,
) -> Result<Opened, CopyError> {
    let mut parts: Vec<&str> = below.split('/').collect();
    let Some(name) = parts.pop() else {
        return Ok(Opened::Other);
    };
    let mut folder: Option<OwnedFd> = None;
    let mut at = path.to_path_buf();
    for part in parts {
        let from = folder.as_ref().map_or(tree, AsFd::as_fd);
        match open_entry(from, part, owner, &at)? {
            Opened::Folder(next) => folder = Some(next),
            Opened::Gone => return Ok(Opened::Gone),
            Opened::File(..) | Opened::Other => return Ok(Opened::Other),
        }
        at.push(part);
    }
    open_entry(folder.as_ref().map_or(tree, AsFd::as_fd), name, owner, &at)
}

/// The reason that a name of the top of the tree stays out of an archive. None for a name that the
/// copy takes.
fn left_at_top(name: &str) -> Option<&'static str> {
    match name {
        "log" | "rollups" | JOB_FILE => None,
        "set-aside" => Some("the files set aside stay on the node"),
        ROLLUPS_LOCK => Some("a lock"),
        _ if is_older_part(name) => Some(
            "a file of the part of the query log of an earlier build, which this build keeps in \
             the state file",
        ),
        _ if name.ends_with(crate::durable::NEW) => Some("a file in its write"),
        _ => Some(NO_READ),
    }
}

/// What a walk of the tree found: the month files with their months, each segment of `log/` whose
/// path reads, and the job file. Each other name goes into its `left_out`.
#[derive(Default)]
struct Walk {
    months: Vec<((i32, u8), Source)>,
    segments: Vec<Listed>,
    job: Option<Source>,
    left_out: Vec<(String, &'static str)>,
    /// Whether the walk reads the head of each segment, by a short open of its own.
    heads: bool,
}

/// A segment of the walk, which keeps no descriptor: its path below the tree, its size at the
/// look, and the number in its head, where the head read.
struct Listed {
    path: String,
    size: u64,
    head: Option<u64>,
}

/// What a walk takes from the top of the tree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Months,
    Rest,
}

impl Walk {
    /// Walk the top of the tree `tree` at `path`, of the owner `owner`, for `part`.
    fn top(
        &mut self,
        tree: BorrowedFd<'_>,
        owner: u32,
        path: &Path,
        part: Part,
    ) -> Result<(), CopyError> {
        for name in names(tree, path)? {
            let name = match name {
                Ok(name) => name,
                Err(lossy) => {
                    if part == Part::Rest {
                        self.left_out.push((format!("{TREE}/{lossy}"), NO_READ));
                    }
                    continue;
                }
            };
            if let Some(why) = left_at_top(&name) {
                if part == Part::Rest {
                    self.left_out.push((format!("{TREE}/{name}"), why));
                }
                continue;
            }
            let wanted = match part {
                Part::Months => name == "rollups",
                Part::Rest => name == "log" || name == JOB_FILE,
            };
            if !wanted {
                continue;
            }
            match (name.as_str(), open_entry(tree, &name, owner, path)?) {
                ("rollups", Opened::Folder(folder)) => {
                    self.months_of(folder.as_fd(), owner, &path.join("rollups"))?;
                }
                ("log", Opened::Folder(folder)) => {
                    self.log(folder.as_fd(), "log", owner, path)?;
                }
                (JOB_FILE, Opened::File(file, size)) => {
                    self.job = Some(Source {
                        path: name,
                        file,
                        size,
                    });
                }
                (_, Opened::Gone) => {}
                _ => self.left_out.push((format!("{TREE}/{name}"), NOT_TRUSTED)),
            }
        }
        Ok(())
    }

    /// The month files of the folder `rollups/` at `at`, opened in the order of their months, each
    /// with its size.
    fn months_of(&mut self, at: BorrowedFd<'_>, owner: u32, path: &Path) -> Result<(), CopyError> {
        let mut found = Vec::new();
        for name in names(at, path)? {
            let month = name.as_deref().ok().and_then(parse_month);
            match (month, name) {
                (Some(month), Ok(name)) => found.push((month, name)),
                (_, Ok(name) | Err(name)) => {
                    self.left_out
                        .push((format!("{TREE}/rollups/{name}"), NO_READ));
                }
            }
        }
        found.sort_unstable();
        #[cfg(test)]
        {
            let mut order: Vec<(i32, u8)> = found.iter().map(|(month, _)| *month).collect();
            hook(Point::Order(&mut order));
            found.sort_by_key(|(month, _)| order.iter().position(|one| one == month));
        }
        for (n, (month, name)) in found.into_iter().enumerate() {
            let here = format!("rollups/{name}");
            match open_entry(at, &name, owner, path)? {
                Opened::File(file, size) => self.months.push((
                    month,
                    Source {
                        path: here,
                        file,
                        size,
                    },
                )),
                Opened::Gone => {}
                _ => self.left_out.push((
                    format!("{TREE}/{here}"),
                    "a link, or no regular file of the owner of the tree",
                )),
            }
            #[cfg(test)]
            hook(Point::Size(n));
            #[cfg(not(test))]
            let _ = n;
        }
        Ok(())
    }

    /// Walk the folder `at` of `log/`, at `below` from the tree, down to the segments: the folders
    /// of a year, a month and a day, and each segment whose path reads.
    fn log(
        &mut self,
        at: BorrowedFd<'_>,
        below: &str,
        owner: u32,
        path: &Path,
    ) -> Result<(), CopyError> {
        let depth = below.split('/').count();
        let folder = path.join(below);
        for name in names(at, &folder)? {
            let name = match name {
                Ok(name) => name,
                Err(lossy) => {
                    self.left_out
                        .push((format!("{TREE}/{below}/{lossy}"), NO_READ));
                    continue;
                }
            };
            let here = format!("{below}/{name}");
            if name.ends_with(crate::durable::NEW) {
                self.left_out
                    .push((format!("{TREE}/{here}"), "a file in its write"));
                continue;
            }
            match look(at, &name, owner, &folder)?.0 {
                Looked::Folder if depth < 4 => match open_entry(at, &name, owner, &folder)? {
                    Opened::Folder(next) => self.log(next.as_fd(), &here, owner, path)?,
                    Opened::Gone => {}
                    _ => self.left_out.push((format!("{TREE}/{here}"), NOT_TRUSTED)),
                },
                Looked::File(size) if depth == 4 && Place::parse(&here).is_some() => {
                    let head = match self.heads {
                        true => match open_entry(at, &name, owner, &folder)? {
                            Opened::File(file, size) => head_number(&file, size),
                            Opened::Gone => continue,
                            _ => {
                                self.left_out.push((format!("{TREE}/{here}"), NOT_TRUSTED));
                                continue;
                            }
                        },
                        false => None,
                    };
                    self.segments.push(Listed {
                        path: here,
                        size,
                        head,
                    });
                }
                Looked::Gone => {}
                Looked::Other => self.left_out.push((format!("{TREE}/{here}"), NOT_TRUSTED)),
                Looked::Folder | Looked::File(_) => {
                    self.left_out.push((format!("{TREE}/{here}"), NO_READ));
                }
            }
        }
        Ok(())
    }
}

/// The number in the head of the segment `file`, where its first frame reads as a head.
fn head_number(file: &OwnedFd, size: u64) -> Option<u64> {
    let len = usize::try_from(size).map_or(HEAD_READ, |size| size.min(HEAD_READ));
    let mut bytes = vec![0; len];
    let read = rustix::io::pread(file, &mut bytes, 0).ok()?;
    bytes.truncate(read);
    let mut unpacked = Vec::new();
    match frame::read(&bytes, 0, Before::default(), &mut unpacked) {
        Ok(frame::Read::Valid {
            header,
            body: Body::Head(head),
        }) if header.number == 0 => Some(head.segment),
        _ => None,
    }
}

/// Copy the tree of the query log of the state root `root` into the staging folder `into`, as
/// `into/telemetry/`, under the holds of a backup. `prune` takes `prune.lock` shared, and `months`
/// takes `rollups.lock` exclusive for the cut of the month files. `months` gets the path of the
/// tree, and gives no hold where no writer can run. A file of the part of the query log that an
/// earlier build kept at the top of the tree is not copied: this build keeps the part in the state
/// file, and the backup takes it in its own read of that file after this copy, under the same hold
/// of `prune.lock`.
///
/// # Errors
///
/// A folder or a file that the copy does not trust, a hold that failed, a month file shorter than
/// its cut, a name of `rollups.lock` that changed during the cut, or a step of a copy that failed.
pub fn copy_tree<P, H, M>(
    root: &Path,
    into: &Path,
    prune: P,
    months: M,
) -> Result<Copied, CopyError>
where
    P: FnOnce() -> Result<H, CopyError>,
    M: FnOnce(&Path) -> Result<Option<Box<dyn CutHold>>, CopyError>,
{
    let mut copied = Copied::default();
    let path = root.join(TREE);
    if open_tree(root)?.is_none() {
        return Ok(copied);
    }
    // Every descriptor of the copy opens under the hold, so none names a file that a rename
    // replaced before it.
    let prune_hold = prune()?;
    let Some((tree, owner)) = open_tree(root)? else {
        return Ok(copied);
    };
    copied.copied_at = Some(wall_ms());
    let staged = into.join(TREE);
    make_folder(&staged)?;
    let mut walk = Walk::default();
    let cut = months(&path)?;
    walk.top(tree.as_fd(), owner, &path, Part::Months)?;
    // A writer can take its shared hold on a new inode of the name while the sizes are read.
    if let Some(cut) = &cut {
        match cut.still_named() {
            Ok(true) => {}
            Ok(false) => return Err(CopyError::LockMoved),
            Err(error) => {
                return Err(io_error(
                    &path.join(ROLLUPS_LOCK),
                    "the look at the lock",
                    error,
                ));
            }
        }
    }
    drop(cut);
    #[cfg(test)]
    hook(Point::Cut);
    for (_, source) in std::mem::take(&mut walk.months) {
        let read = copy_file(&source, &staged, None)?;
        if read < source.size {
            return Err(CopyError::Short {
                path: path.join(&source.path),
                size: source.size,
                read,
            });
        }
        copied.files.push((format!("{TREE}/{}", source.path), read));
        #[cfg(test)]
        hook(Point::Copied(&source.path));
    }
    walk.heads = true;
    walk.top(tree.as_fd(), owner, &path, Part::Rest)?;
    #[cfg(test)]
    hook(Point::Listed);
    // The segments by the numbers of their heads, those whose head does not read last. Each copy
    // goes up to its size at the start of the copy, so the open segment, which grows, comes last.
    // Each segment opens at the start of its copy and closes at its end.
    let mut segments = std::mem::take(&mut walk.segments);
    segments.sort_by(|one, other| {
        (one.head.is_none(), one.head, &one.path).cmp(&(
            other.head.is_none(),
            other.head,
            &other.path,
        ))
    });
    let newest = segments.iter().rposition(|listed| listed.head.is_some());
    for (n, listed) in segments.into_iter().enumerate() {
        let mut source = match open_below(tree.as_fd(), owner, &path, &listed.path)? {
            Opened::File(file, size) => Source {
                path: listed.path,
                file,
                size,
            },
            Opened::Gone => continue,
            Opened::Folder(_) | Opened::Other => {
                walk.left_out
                    .push((format!("{TREE}/{}", listed.path), NOT_TRUSTED));
                continue;
            }
        };
        #[cfg(test)]
        hook(Point::Opened(&source.path));
        // A segment whose head did not read at the list can be one that the writer made after
        // the list, and that it still writes: its copy is scanned as that of the newest, whatever
        // its head reads now, because the writer can end the head at any time up to the copy.
        let scanned = Some(n) == newest || listed.head.is_none();
        let mut read = copy_segment(&mut source, &staged)?;
        let mut tries = 0;
        while scanned && damaged_within(&staged.join(&source.path), read)? {
            if tries == COPY_AGAIN {
                copied
                    .damaged
                    .get_or_insert_with(|| format!("{TREE}/{}", source.path));
                break;
            }
            tries += 1;
            read = copy_segment(&mut source, &staged)?;
        }
        copied.files.push((format!("{TREE}/{}", source.path), read));
        #[cfg(test)]
        hook(Point::Copied(&source.path));
    }
    if let Some(job) = walk.job.take() {
        let read = copy_file(&job, &staged, None)?;
        copied.files.push((format!("{TREE}/{}", job.path), read));
        #[cfg(test)]
        hook(Point::Copied(&job.path));
    }
    drop(prune_hold);
    copied.left_out = walk.left_out;
    Ok(copied)
}

/// The copy of the segment `source` up to its size at the start of this copy.
fn copy_segment(source: &mut Source, staged: &Path) -> Result<u64, CopyError> {
    let size = rustix::fs::fstat(&source.file)
        .map_err(|errno| {
            io_error(
                Path::new(&source.path),
                "the look at a segment",
                errno.into(),
            )
        })?
        .st_size;
    source.size = u64::try_from(size).unwrap_or(0);
    copy_file(source, staged, Some(source.size / 2))
}

/// Whether the staged copy at `path` of the newest segment, over its first `len` bytes, holds
/// damage within them: a frame that reads starts after the end of the frames that read from its
/// head. Bytes past that end with no frame after them are a torn tail, which the restored start
/// cuts.
fn damaged_within(path: &Path, len: u64) -> Result<bool, CopyError> {
    let bytes =
        std::fs::read(path).map_err(|error| io_error(path, "the read of a staged file", error))?;
    let end = usize::try_from(len).map_or(bytes.len(), |len| len.min(bytes.len()));
    let bytes = &bytes[..end];
    let mut budget = Budget::of_file(bytes);
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, Before::default(), &mut unpacked, &mut budget) {
            State::Valid { header, .. } => at += header.frame_len(),
            State::Unsupported(envelope) => at += envelope.frame_len(),
            State::TornTail => return Ok(false),
            State::Corrupt { after, .. } => return Ok(after != After::Nothing),
        }
    }
    Ok(false)
}

/// Copy the file `source` into `staged`, at its path, up to its size, with mode 0600. Where `half`
/// is set, the hook of the tests runs after that many bytes. It gives the bytes that it read: a
/// short read ends the copy where it ends.
fn copy_file(source: &Source, staged: &Path, half: Option<u64>) -> Result<u64, CopyError> {
    let to = staged.join(&source.path);
    if let Some(folder) = to.parent() {
        make_folder(folder)?;
    }
    match std::fs::remove_file(&to) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(io_error(
                &to,
                "the removal of an earlier staged copy",
                error,
            ));
        }
        _ => {}
    }
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&to)
        .map_err(|error| io_error(&to, "the make of a staged file", error))?;
    let mut buffer = vec![0; 1 << 16];
    let mut at = 0u64;
    let mut halfway = half.filter(|half| *half > 0);
    while at < source.size {
        let mut want = (source.size - at).min(buffer.len() as u64);
        if let Some(half) = halfway {
            want = want.min(half - at);
        }
        let want = usize::try_from(want).unwrap_or(buffer.len());
        let read = rustix::io::pread(&source.file, &mut buffer[..want], at).map_err(|errno| {
            io_error(
                Path::new(&source.path),
                "the read of a file of the tree",
                errno.into(),
            )
        })?;
        if read == 0 {
            break;
        }
        out.write_all(&buffer[..read])
            .map_err(|error| io_error(&to, "the write of a staged file", error))?;
        at += read as u64;
        if halfway.is_some_and(|half| at >= half) {
            halfway = None;
            #[cfg(test)]
            hook(Point::Inside(&source.path));
        }
    }
    out.sync_all()
        .map_err(|error| io_error(&to, "the sync of a staged file", error))?;
    Ok(at)
}

/// The make of the staged folder `path` and the folders above it in the staging, each with mode
/// 0700 whatever the umask.
fn make_folder(path: &Path) -> Result<(), CopyError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)))
        .map_err(|error| io_error(path, "the make of a staged folder", error))
}

fn io_error(path: &Path, step: &'static str, source: io::Error) -> CopyError {
    CopyError::Io {
        path: path.to_path_buf(),
        step,
        source,
    }
}

/// The wall clock, in milliseconds since the Unix epoch.
fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

/// The bytes that a copy of the tree of the state root `root` stages, by a walk read only with the
/// rules of the copy and no hold: the month files, the segments and the job file. Nothing where
/// the state root holds no tree.
///
/// # Errors
///
/// A folder or a file that the walk does not trust, or a step of the walk that failed.
pub fn tree_bytes(root: &Path) -> Result<u64, CopyError> {
    let Some((tree, owner)) = open_tree(root)? else {
        return Ok(0);
    };
    let path = root.join(TREE);
    let mut walk = Walk::default();
    walk.top(tree.as_fd(), owner, &path, Part::Months)?;
    walk.top(tree.as_fd(), owner, &path, Part::Rest)?;
    let months = walk.months.iter().map(|(_, source)| source.size);
    let segments = walk.segments.iter().map(|listed| listed.size);
    let job = walk.job.iter().map(|source| source.size);
    let rest = segments.chain(job);
    Ok(months.chain(rest).fold(0, u64::saturating_add))
}

/// What a restore lists of the redactions of its target, which the archive can lack. Its `Debug`
/// gives counts, and never who asked.
pub struct TargetRedactions {
    /// Each retained record of the part of the target, the newest first, each with whether a
    /// record of the staged part of the archive equals it. Or why the part of the target does not
    /// read.
    pub records: Result<Vec<(Redaction, bool)>, String>,
    /// Why no record carries the mark of an equal one: the staged part of the archive is missing
    /// or does not read. None where it read.
    pub no_mark: Option<String>,
    /// The job of the job file of the target, with its next job. None where no file stands. Or
    /// why it does not read.
    pub job: Result<Option<PendingJob>, String>,
}

/// The job of the job file of a target, as a restore lists it: its id, its requests and its next
/// job. It leaves out what the job did so far, as its boundary, its cursors and the names of the
/// files that it deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingJob {
    pub id: u64,
    pub requests: Vec<PendingRequest>,
    pub next: Option<PendingNext>,
}

/// The job that waits after a [`PendingJob`]: its id and its requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNext {
    pub id: u64,
    pub requests: Vec<PendingRequest>,
}

/// One request of a pending job: who asked, when, its number in its job, its column and whether
/// it purges. Its `Debug` gives the length of `who`, and never its text.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub who: String,
    pub at: i64,
    pub number: u32,
    pub column: crate::Column,
    pub purge: bool,
}

impl std::fmt::Debug for TargetRedactions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let records = self.records.as_ref().map(Vec::len);
        let marked = self
            .records
            .as_ref()
            .map(|records| records.iter().filter(|(_, equal)| *equal).count());
        f.debug_struct("TargetRedactions")
            .field("records", &records)
            .field("marked", &marked)
            .field("no_mark", &self.no_mark)
            .field("job", &self.job)
            .finish()
    }
}

impl std::fmt::Debug for PendingRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingRequest")
            .field("who_bytes", &self.who.len())
            .field("at", &self.at)
            .field("number", &self.number)
            .field("column", &self.column)
            .field("purge", &self.purge)
            .finish()
    }
}

impl PendingJob {
    /// The job of a job file, as a restore lists it.
    pub(crate) fn of(job: &frame::Job) -> Self {
        Self {
            id: job.id,
            requests: job.requests.iter().map(PendingRequest::of).collect(),
            next: job.next.as_ref().map(|next| PendingNext {
                id: next.id,
                requests: next.requests.iter().map(PendingRequest::of).collect(),
            }),
        }
    }
}

impl PendingRequest {
    /// The request of a job file, as a restore lists it.
    fn of(request: &frame::Request) -> Self {
        Self {
            who: request.who.clone(),
            at: request.at,
            number: request.number,
            column: request.column,
            purge: request.purge,
        }
    }
}

/// Whether two records of redactions are of the same request: its job, its number, its column,
/// its time, its rows and who asked. The names of the deleted files are left out, as a second
/// write of the record after a cut can add to them.
fn same_record(one: &Redaction, two: &Redaction) -> bool {
    (
        one.job,
        one.request,
        one.column,
        one.at_ms,
        one.rows,
        &one.who,
    ) == (
        two.job,
        two.request,
        two.column,
        two.at_ms,
        two.rows,
        &two.who,
    )
}

/// The redactions of the target of a restore, read only and with no look at a clock: each
/// retained record of the part in the state file of the state root `node`, each marked where a
/// record of the part in the state file of `archive`, a folder of the staged archive, is of the
/// same request ([`same_record`]), and the job file at `job`. The tree of the target holds the job
/// file: the state root on a disk, the runtime folder in memory mode. `job` is None where the place
/// of the tree does not read. Each record of the archive gives one mark.
#[must_use]
pub fn target_redactions(
    node: &Path,
    job: Option<&Path>,
    archive: Option<&Path>,
) -> TargetRedactions {
    let staged = archive
        .ok_or_else(|| "the archive holds no part of the query log".to_owned())
        .and_then(|archive| {
            crate::part::read_redactions(archive, None).map_err(|error| error.to_string())
        });
    let no_mark = staged.as_ref().err().cloned();
    let mut left = staged.unwrap_or_default();
    let records = crate::part::read_redactions(node, None)
        .map_err(|error| error.to_string())
        .map(|records| {
            records
                .into_iter()
                .map(|record| {
                    let equal = left.iter().position(|one| same_record(one, &record));
                    if let Some(at) = equal {
                        left.swap_remove(at);
                    }
                    (record, equal.is_some())
                })
                .collect()
        });
    let job = match job {
        None => Err("the place of the query log of this node does not read".to_owned()),
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => job_of(&bytes)
                .map(|job| Some(PendingJob::of(&job)))
                .ok_or_else(|| format!("{}: the job file does not read", path.display())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", path.display())),
        },
    };
    TargetRedactions {
        records,
        no_mark,
        job,
    }
}

/// The job of the bytes of a job file: one valid frame of the kind `Job`, and nothing after it.
fn job_of(bytes: &[u8]) -> Option<Box<frame::Job>> {
    let mut unpacked = Vec::new();
    let mut budget = Budget::of_file(bytes);
    match frame::read_within(bytes, 0, Before::default(), &mut unpacked, &mut budget) {
        Ok(frame::Read::Valid {
            header,
            body: Body::Job(job),
        }) if header.frame_len() == bytes.len() => Some(job),
        _ => None,
    }
}
