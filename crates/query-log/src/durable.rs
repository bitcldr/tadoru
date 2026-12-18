//! The layer of files that every write of the segment log goes through, and the five durable forms
//! of a change.
//!
//! A change of a folder is on the disk only after an `fsync` of that folder: a rename, a new file,
//! a new folder and a removed one. A write is on the disk only after an `fsync` or an `fdatasync`
//! of its file. Before that, a power cut can keep any part of the writes, in any order. So each
//! change of a file of the log takes one of five forms:
//!
//! 1. A small file: write `<name>.new`, sync it, rename it over `<name>`, sync the folder
//!    ([`Tree::replace`]).
//! 2. A file written again: the same steps, in many writes ([`Tree::rewrite`]).
//! 3. An append: whole frames at the end of the data of a file, then `fdatasync` ([`Appending`]).
//! 4. A new file or folder: make it, then sync the folder that holds it ([`Tree::make_folders`],
//!    [`Tree::create`]). Each sync runs also where the folder stands already, because a process
//!    that was cut can have made it and not synced it.
//! 5. A delete, a set aside, or an empty folder: one `unlink`, one move that replaces nothing, or
//!    one `rmdir`, then a sync of each folder that changed ([`Tree::remove`], [`Tree::set_aside`],
//!    [`Tree::remove_folder`]). A move across two folders is a hard link, a sync of the new folder,
//!    an unlink and a sync of the old folder, so a cut leaves the file in one place or in both, and
//!    never in neither. A move that finds the file at its new name already, as a cut between the
//!    link and the unlink leaves it, syncs the new folder before the unlink. A second name alone
//!    ([`Tree::link_aside`]) is the link and its sync, for a caller that then replaces the old
//!    name by form 2.
//!
//! A rename within one folder is taken to be whole after a cut: the old name or the new one, as
//! every rename over a file must take it.
//!
//! After an `fsync` of a folder fails, the state of its names is not known. So the root stops: each
//! later op of each tree of it in the process, and of each file that such a tree opened, refuses
//! with [`DurableError::Stopped`] until a restart. A new tree syncs every folder of its root again
//! before its first write, and a folder is on the disk once such a sync ends well.
//!
//! Each syscall that changes the tree is one [`Op`], and [`perform`] does each one. The hook of the
//! tests sees each op on its way, so it can record it, fail it, or hold it.
//!
//! The layer trusts the state root as the server's alone, and checks what is cheap to check: it
//! walks each path one name at a time and never follows a symbolic link, each folder that it opens,
//! and the folder that holds the root, belongs to the user of the server and lets no group or other
//! user write, and each file that it opens is a regular file. It checks a path before its first op,
//! so a refusal changes nothing. A rename of a folder that it holds open, by another process of the
//! same user, is not checked: such a process can change any file of the state root already. A
//! rename over a file, a delete, a set aside and an `rmdir` each take a [`BackupsOut`] of the tree,
//! so none runs while a backup copies it.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::StoreError;
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::retention::{self, Account, NoRoom};

pub mod counts;
#[cfg(test)]
pub(crate) mod hooks;
#[cfg(test)]
pub(crate) mod images;

#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod tests;

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::durable";

/// The end of the name of a file that is written whole before its rename over the file.
pub const NEW: &str = ".new";

/// The longest path that the layer takes, in bytes.
const MAX_PATH: usize = 255;

/// A syscall of the layer, as the words of an error name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    MakeFolder,
    Create,
    Open,
    Stat,
    Write,
    SyncData,
    Sync,
    SyncAll,
    Cut,
    Allocate,
    Rename,
    Link,
    Unlink,
    RemoveFolder,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MakeFolder => "mkdir",
            Self::Create => "create",
            Self::Open => "open",
            Self::Stat => "fstat",
            Self::Write => "write",
            Self::SyncData => "fdatasync",
            Self::Sync => "fsync",
            Self::SyncAll => "syncfs",
            Self::Cut => "ftruncate",
            Self::Allocate => "fallocate",
            Self::Rename => "rename",
            Self::Link => "link",
            Self::Unlink => "unlink",
            Self::RemoveFolder => "rmdir",
        })
    }
}

/// Why the layer does not trust an entry of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// A folder of another user, who could swap what it holds.
    Owner(u32),
    /// A folder that lets its group or every user write to it, with its mode.
    Open(u32),
    NotAFolder,
    NotAFile,
}

impl fmt::Display for Untrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner(uid) => {
                write!(f, "it belongs to user {uid}, not to the user of the server")
            }
            Self::Open(mode) => write!(f, "its mode {mode:o} lets other users write to it"),
            Self::NotAFolder => f.write_str("it is not a folder"),
            Self::NotAFile => f.write_str("it is not a regular file"),
        }
    }
}

/// What failed in the layer of files.
#[derive(Debug, thiserror::Error)]
pub enum DurableError {
    /// A path that no file of the store has: empty, absolute, with an empty name, `.`, `..`, or a
    /// byte other than a letter, a digit, `.`, `_` or `-`.
    #[error("{path:?} is not a path of the query log")]
    BadPath { path: String },
    /// A syscall failed. The state of what it covered is not known.
    #[error("{step} of {} failed: {source}", path.display())]
    Failed {
        path: PathBuf,
        step: Step,
        #[source]
        source: io::Error,
    },
    /// An entry of the tree that the layer does not trust. Nothing changed.
    #[error("{} is not safe for the query log: {why}", path.display())]
    Untrusted { path: PathBuf, why: Untrusted },
    /// A sync of a folder of the root failed before, so the root takes no write until a restart.
    #[error("the query log writes nothing more under {} until a restart, because an fsync of a folder failed", path.display())]
    Stopped { path: PathBuf },
    /// A [`BackupsOut`] of another tree.
    #[error("the hold that keeps a backup out of {} was taken for another tree", path.display())]
    OtherTree { path: PathBuf },
    /// The account of the log refused a step of growth of the file before its first syscall.
    /// Nothing changed.
    #[error("no room in the query log for {}: {why}", path.display())]
    NoRoom { path: PathBuf, why: NoRoom },
}

impl DurableError {
    /// Whether the account of the log refused the step, so nothing changed.
    #[must_use]
    pub const fn is_no_room(&self) -> bool {
        matches!(self, Self::NoRoom { .. })
    }
}

/// The proof that no backup copies the tree now: `prune.lock` held exclusive, until it drops. Only
/// [`Tree::backups_out`] makes one, for its own tree. It owns a share of the state of its tree and
/// borrows no [`Tree`], so a writer can keep it across its turns and across calls that take
/// `&mut self`.
pub struct BackupsOut {
    shared: Arc<Shared>,
    _hold: Hold,
}

impl fmt::Debug for BackupsOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupsOut")
            .field("tree", &self.shared.path)
            .finish()
    }
}

/// What an `fallocate` gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// The file system holds the room past the end of the file.
    Given,
    /// The file system or the platform has no such call. The writes still work.
    Unsupported,
}

/// What a set aside did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetAside {
    Moved,
    /// Another entry has the name. Nothing changed, and the caller tries the next name.
    Taken,
}

/// What a removal of a folder did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// The folder is gone, or it was gone already.
    Removed,
    /// The folder holds an entry. Nothing changed.
    NotEmpty,
}

/// A name in a folder.
#[derive(Clone, Copy)]
struct At<'a>(BorrowedFd<'a>, &'a str);

/// One syscall that changes the tree.
#[derive(Clone, Copy)]
enum Op<'a> {
    MakeFolder(At<'a>),
    Create(At<'a>),
    Open(At<'a>),
    Write(BorrowedFd<'a>, u64, &'a [u8]),
    SyncData(BorrowedFd<'a>),
    Sync(BorrowedFd<'a>),
    /// A sync of the whole file system of the folder, with `syncfs`.
    SyncAll(BorrowedFd<'a>),
    Cut(BorrowedFd<'a>, u64),
    Allocate(BorrowedFd<'a>, u64, u64),
    /// A rename over the file that stands where the flag is set, and else one that replaces none.
    Rename(At<'a>, At<'a>, bool),
    /// A second name for a file, which replaces none.
    Link(At<'a>, At<'a>),
    Unlink(At<'a>),
    RemoveFolder(At<'a>),
}

impl Op<'_> {
    const fn step(&self) -> Step {
        match self {
            Self::MakeFolder(_) => Step::MakeFolder,
            Self::Create(_) => Step::Create,
            Self::Open(_) => Step::Open,
            Self::Write(..) => Step::Write,
            Self::SyncData(_) => Step::SyncData,
            Self::Sync(_) => Step::Sync,
            Self::SyncAll(_) => Step::SyncAll,
            Self::Cut(..) => Step::Cut,
            Self::Allocate(..) => Step::Allocate,
            Self::Rename(..) => Step::Rename,
            Self::Link(..) => Step::Link,
            Self::Unlink(_) => Step::Unlink,
            Self::RemoveFolder(_) => Step::RemoveFolder,
        }
    }
}

/// What a syscall gave.
enum Done {
    Nothing,
    File(OwnedFd),
    Wrote(usize),
}

impl Done {
    fn file(self) -> io::Result<OwnedFd> {
        match self {
            Self::File(file) => Ok(file),
            Self::Nothing | Self::Wrote(_) => Err(io::Error::other("the open gave no descriptor")),
        }
    }
}

/// Do one syscall of the layer. Every change of the tree goes through here.
fn perform(op: Op<'_>) -> io::Result<Done> {
    use rustix::fs;
    let _counted = counts::Counted::of(&op);
    let nothing = |()| Done::Nothing;
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let done = match op {
        Op::MakeFolder(At(folder, name)) => fs::mkdirat(folder, name, Mode::RWXU).map(nothing),
        Op::Create(At(folder, name)) => {
            let made = flags | OFlags::CREATE | OFlags::EXCL;
            fs::openat(folder, name, made, Mode::RUSR | Mode::WUSR).map(Done::File)
        }
        // With no wait, so a name that is a FIFO cannot hold the open; the caller checks the type.
        Op::Open(At(folder, name)) => {
            fs::openat(folder, name, flags | OFlags::NONBLOCK, Mode::empty()).map(Done::File)
        }
        Op::Write(file, at, bytes) => rustix::io::pwrite(file, bytes, at).map(Done::Wrote),
        Op::SyncData(file) => sync_data(file).map(nothing),
        Op::Sync(file) => fs::fsync(file).map(nothing),
        Op::SyncAll(folder) => sync_all(folder).map(nothing),
        Op::Cut(file, len) => fs::ftruncate(file, len).map(nothing),
        Op::Allocate(file, at, len) => allocate(file, at, len).map(nothing),
        Op::Rename(At(from, old), At(to, new), true) => {
            fs::renameat(from, old, to, new).map(nothing)
        }
        Op::Rename(At(from, old), At(to, new), false) => {
            fs::renameat_with(from, old, to, new, RenameFlags::NOREPLACE).map(nothing)
        }
        Op::Link(At(from, old), At(to, new)) => {
            fs::linkat(from, old, to, new, AtFlags::empty()).map(nothing)
        }
        Op::Unlink(At(folder, name)) => fs::unlinkat(folder, name, AtFlags::empty()).map(nothing),
        Op::RemoveFolder(At(folder, name)) => {
            fs::unlinkat(folder, name, AtFlags::REMOVEDIR).map(nothing)
        }
    };
    done.map_err(io::Error::from)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sync_data(file: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::fdatasync(file)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn sync_data(file: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::fsync(file)
}

/// Sync the file system of `folder` with `syncfs`. Only Linux has it, and only Linux 5.17 and
/// later report through it both an error of write-back and the result of the commit of the
/// journal, so [`syncfs_reports`] says where the layer takes it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn sync_all(folder: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::syncfs(folder)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn sync_all(_: BorrowedFd<'_>) -> rustix::io::Result<()> {
    Err(Errno::NOSYS)
}

/// Room past the end of the file, with no change of its size.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn allocate(file: BorrowedFd<'_>, at: u64, len: u64) -> rustix::io::Result<()> {
    rustix::fs::fallocate(file, rustix::fs::FallocateFlags::KEEP_SIZE, at, len)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn allocate(_: BorrowedFd<'_>, _: u64, _: u64) -> rustix::io::Result<()> {
    Err(Errno::NOSYS)
}

/// Whether a `syncfs` on the kernel of `release`, such as `6.1.0-13-arm64`, reports each error
/// that a sync of each folder would: Linux 5.17 or later. Any other system, or a release that does
/// not read, takes the sync folder by folder.
fn syncfs_reports(release: Option<&str>) -> bool {
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    let Some(release) = release.filter(|_| linux) else {
        return false;
    };
    let mut numbers = release
        .split(|byte: char| !byte.is_ascii_digit())
        .map(str::parse::<u32>);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (5, 17),
        _ => false,
    }
}

/// The release of the running kernel, as `/proc/sys/kernel/osrelease` gives it.
fn kernel_release() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|release| release.trim().to_owned())
}

/// The refusals of a call that found no room or no quota: it gave no block.
const ROOM_REFUSALS: &[Errno] = &[Errno::NOSPC, Errno::DQUOT];

/// Whether `error` is one of `errnos`.
fn is(error: &io::Error, errnos: &[Errno]) -> bool {
    errnos
        .iter()
        .any(|errno| error.raw_os_error() == Some(errno.raw_os_error()))
}

/// Whether an `fallocate` failed only for want of the call.
fn unsupported(error: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let refusals = [Errno::OPNOTSUPP, Errno::NOSYS];
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let refusals = [Errno::NOSYS];
    is(error, &refusals)
}

/// The names of a path below the root, each checked.
fn parts(path: &str) -> Result<Vec<&str>, DurableError> {
    let fits = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    let parts: Vec<&str> = path.split('/').collect();
    match path.len() <= MAX_PATH && parts.iter().all(|part| fits(part)) {
        true => Ok(parts),
        false => Err(DurableError::BadPath {
            path: path.to_owned(),
        }),
    }
}

/// The folder of a file and its name: `log/2026/12/02` and `001.seg`.
fn split(path: &str) -> Result<(Vec<&str>, &str), DurableError> {
    let mut parts = parts(path)?;
    let name = parts.pop().unwrap_or_default();
    Ok((parts, name))
}

/// Why `stat` is no folder that the layer trusts, if it is not.
fn folder_trust(stat: &rustix::fs::Stat) -> Option<Untrusted> {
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

/// Why `stat` is no folder that the layer trusts to hold the root, if it is not. A folder of root
/// or of the user of the server, which no other user can write, or only with the sticky bit, so
/// no other user can swap the root.
fn parent_trust(stat: &rustix::fs::Stat) -> Option<Untrusted> {
    #[allow(
        clippy::useless_conversion,
        reason = "the type of the mode differs by platform"
    )]
    let mode = u32::from(stat.st_mode);
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Some(Untrusted::NotAFolder);
    }
    if stat.st_uid != 0 && stat.st_uid != rustix::process::geteuid().as_raw() {
        return Some(Untrusted::Owner(stat.st_uid));
    }
    (mode & 0o022 != 0 && mode & 0o1000 == 0).then_some(Untrusted::Open(mode & 0o7777))
}

/// Whether `name` in the folder `at` has a shape of a folder of the store: `log`, `rollups` and
/// `set-aside`, and the year, the month and the day under `log`.
fn shaped(at: &[&str], name: &str) -> bool {
    let digits =
        |count: usize| name.len() == count && name.bytes().all(|byte| byte.is_ascii_digit());
    match at {
        [] => matches!(name, "log" | "rollups" | "set-aside"),
        ["log"] => digits(4),
        ["log", _] | ["log", _, _] => digits(2),
        _ => false,
    }
}

/// What a check found at a name.
enum Found {
    Missing,
    File,
    Folder,
    Other,
}

/// How a walk down to a folder treats each folder on its way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// Open each one.
    Open,
    /// Open each one and sync the folder above it.
    Sync,
    /// Make each one where it is missing, and sync the folder above it.
    Make,
}

/// A root of a tree by its device and inode.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    dev: rustix::fs::Dev,
    ino: u64,
}

impl Key {
    #[allow(
        clippy::useless_conversion,
        reason = "the type of the inode differs by platform"
    )]
    fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            dev: stat.st_dev,
            ino: u64::from(stat.st_ino),
        }
    }
}

/// The roots that stopped in this process. A stop holds for the root, not for one tree, so a new
/// tree of the same root in the same process refuses too. A restart clears it: the new process
/// syncs every folder again before its first write.
///
/// Each entry holds the descriptor of its root that its trees share, so the inode stays, and no new
/// folder can take its number while the process runs.
static STOPPED: Mutex<Vec<(Key, Arc<OwnedFd>)>> = Mutex::new(Vec::new());

/// Whether any root stopped, so an op of a tree takes no lock while none did.
static ANY_STOPPED: AtomicBool = AtomicBool::new(false);

fn is_stopped(key: Key) -> bool {
    ANY_STOPPED.load(Ordering::Acquire)
        && STOPPED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(stopped, _)| *stopped == key)
}

/// What a tree and each file that it opened share: the root, the hook, and whether the root
/// stopped.
struct Shared {
    path: PathBuf,
    key: Key,
    /// The descriptor of the root, which the tree, its files and the entry of a stop share.
    root: Arc<OwnedFd>,
    hooks: hooks::Hooks,
    stopped: AtomicBool,
    /// The account of the files under `log/`, once a writer bound one.
    account: OnceLock<Arc<Account>>,
}

impl Shared {
    /// Refuse where the root stopped.
    fn live(&self) -> Result<(), DurableError> {
        if self.stopped.load(Ordering::Acquire) || is_stopped(self.key) {
            self.stopped.store(true, Ordering::Release);
            return Err(DurableError::Stopped {
                path: self.path.clone(),
            });
        }
        Ok(())
    }

    fn run(&self, op: Op<'_>) -> Result<io::Result<Done>, DurableError> {
        self.live()?;
        Ok(self.hooks.run(op))
    }

    /// Stop the root, for each tree of it in this process.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let mut stopped = STOPPED.lock().unwrap_or_else(PoisonError::into_inner);
        if !stopped.iter().any(|(key, _)| *key == self.key) {
            stopped.push((self.key, Arc::clone(&self.root)));
        }
        ANY_STOPPED.store(true, Ordering::Release);
    }
}

/// The root folder of the store, which each path of the layer is under.
pub struct Tree {
    shared: Arc<Shared>,
    keep_out: Arc<dyn KeepBackupsOut>,
}

impl fmt::Debug for Tree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tree")
            .field("path", &self.shared.path)
            .finish()
    }
}

impl Tree {
    /// Form 4 for the root: make the folder `name` in `parent` where it is missing, then sync
    /// `parent`, always, and open it. Then sync every folder of the tree, so a folder that a failed
    /// sync of an earlier process left in doubt is on the disk before the first write: on Linux 5.17
    /// and later with one `syncfs` and an `fsync` of the root, and on an older kernel or another
    /// system folder by folder from the root down. `keep_out` is the hold of `prune.lock` that keeps a backup out while a step
    /// moves or removes a file.
    ///
    /// # Errors
    ///
    /// A name that is not one name, a root or a parent that the layer does not trust, a root that
    /// stopped in this process, or the syscall that failed.
    pub fn make(
        parent: &Path,
        name: &str,
        keep_out: Arc<dyn KeepBackupsOut>,
    ) -> Result<Self, DurableError> {
        let (above, name) = split(name)?;
        if !above.is_empty() {
            let path = format!("{}/{name}", above.join("/"));
            return Err(DurableError::BadPath { path });
        }
        let path = parent.join(name);
        let failed = |at: &Path, step| {
            let path = at.to_path_buf();
            move |source| DurableError::Failed { path, step, source }
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let holder = rustix::fs::open(parent, flags, Mode::empty())
            .map_err(io::Error::from)
            .map_err(failed(parent, Step::Open))?;
        let stat = rustix::fs::fstat(&holder).map_err(io::Error::from);
        let stat = stat.map_err(failed(parent, Step::Stat))?;
        if let Some(why) = parent_trust(&stat) {
            let path = parent.to_path_buf();
            return Err(DurableError::Untrusted { path, why });
        }
        let stopped = || DurableError::Stopped { path: path.clone() };
        if let Ok(stat) = rustix::fs::statat(&holder, name, AtFlags::SYMLINK_NOFOLLOW)
            && is_stopped(Key::of(&stat))
        {
            return Err(stopped());
        }
        if let Some(why) = trust(holder.as_fd(), name, &path)? {
            return Err(DurableError::Untrusted { path, why });
        }
        let hooks = hooks::Hooks::of(&path);
        let made = hooks.run(Op::MakeFolder(At(holder.as_fd(), name)));
        if let Err(error) = made
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(failed(&path, Step::MakeFolder)(error));
        }
        let root = open_folder(holder.as_fd(), name, &path)?;
        let stat = rustix::fs::fstat(&root).map_err(io::Error::from);
        let key = Key::of(&stat.map_err(failed(&path, Step::Stat))?);
        if is_stopped(key) {
            return Err(stopped());
        }
        let shared = Shared {
            path,
            key,
            root: Arc::new(root),
            hooks,
            stopped: AtomicBool::new(false),
            account: OnceLock::new(),
        };
        if let Err(error) = shared.hooks.run(Op::Sync(holder.as_fd())) {
            shared.stop();
            return Err(failed(parent, Step::Sync)(error));
        }
        let tree = Self {
            shared: Arc::new(shared),
            keep_out,
        };
        let release = tree.shared.hooks.kernel_release();
        match syncfs_reports(release.as_deref()) && !tree.shared.hooks.walks_folders() {
            true => tree.sync_file_system()?,
            false => tree.sync_every_folder()?,
        }
        Ok(tree)
    }

    /// Sync the whole file system of the root with one `syncfs`, which puts each folder of the
    /// tree on the disk and reports both an error of write-back and the result of the commit of
    /// the journal, then sync the root itself, where ext4 reports an error after a shutdown of the
    /// file system. A sync that fails stops the root.
    fn sync_file_system(&self) -> Result<(), DurableError> {
        let synced = self.run(&[], Op::SyncAll(self.shared.root.as_fd()));
        if let Err(DurableError::Failed { .. }) = synced {
            self.shared.stop();
        }
        synced?;
        let root = Arc::clone(&self.shared.root);
        let synced = self.run(&[], Op::Sync(root.as_fd()));
        if let Err(DurableError::Failed { .. }) = synced {
            self.shared.stop();
        }
        synced.map(drop)
    }

    /// Sync each folder of the tree, the root first and each folder before the folders in it, where
    /// the system has no `syncfs`. A folder is opened only when its turn comes. A folder that has
    /// no shape of a folder of the store is passed over, and the log names it. A name that goes away
    /// between the list of its folder and its stat, or a folder below the root between its stat and
    /// its turn, as a prune of a running writer removes it, is passed over: it holds nothing that a
    /// sync could keep, and the remove itself is for its own steps to sync.
    fn sync_every_folder(&self) -> Result<(), DurableError> {
        let mut stack: Vec<Vec<String>> = vec![Vec::new()];
        while let Some(at) = stack.pop() {
            let at_parts: Vec<&str> = at.iter().map(String::as_str).collect();
            let folder = match self.walk(&at_parts, Walk::Open) {
                Err(DurableError::Failed { source, .. })
                    if !at_parts.is_empty() && source.kind() == io::ErrorKind::NotFound =>
                {
                    continue;
                }
                walked => walked?,
            };
            self.sync(&at_parts, &folder)?;
            // A second descriptor of the folder that is read, with no open of `.` again.
            let listed = folder
                .try_clone()
                .and_then(|copy| rustix::fs::Dir::new(copy).map_err(io::Error::from));
            let mut listed_names = Vec::new();
            for entry in listed.map_err(self.failed(&at_parts, Step::Open))? {
                let entry =
                    entry.map_err(|errno| self.failed(&at_parts, Step::Open)(errno.into()))?;
                let Ok(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if name != "." && name != ".." {
                    listed_names.push(name);
                }
            }
            #[cfg(test)]
            hooks::listed(&self.under(&at_parts));
            let mut names = Vec::new();
            for name in listed_names {
                let here = [&at_parts[..], &[name.as_str()]].concat();
                let stat =
                    match rustix::fs::statat(&folder, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(stat) => stat,
                        Err(Errno::NOENT) => continue,
                        Err(errno) => return Err(self.failed(&here, Step::Stat)(errno.into())),
                    };
                if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
                    continue;
                }
                match shaped(&at_parts, &name) {
                    true => names.push(name),
                    false => tracing::warn!(
                        target: TARGET,
                        folder = %self.under(&here).display(),
                        "a folder of the query log that is no folder of the store is passed over"
                    ),
                }
            }
            names.sort_unstable_by(|one, two| two.cmp(one));
            stack.extend(
                names
                    .into_iter()
                    .map(|name| [at.clone(), vec![name]].concat()),
            );
        }
        Ok(())
    }

    /// Refuse where the root stopped, as after a sync that failed.
    ///
    /// # Errors
    ///
    /// [`DurableError::Stopped`] where the root stopped.
    pub fn live(&self) -> Result<(), DurableError> {
        self.shared.live()
    }

    /// The root on the disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// A second handle on this tree: the same root, its stop, its account and its hold of
    /// `prune.lock`. The reads of a flow take one, so they see what the writer of the flow writes.
    pub(crate) fn share(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            keep_out: Arc::clone(&self.keep_out),
        }
    }

    /// Bind `account` to the files under `log/` of this tree and of each file that it opens from
    /// now on. A tree takes one account: the one that it holds.
    pub fn bind_room(&self, account: Arc<Account>) -> Arc<Account> {
        Arc::clone(self.shared.account.get_or_init(|| account))
    }

    /// The account of the log, where one is bound.
    #[must_use]
    pub fn account(&self) -> Option<&Arc<Account>> {
        self.shared.account.get()
    }

    /// The account, where one is bound and `path` is under `log/` or `set-aside/`.
    fn account_of(&self, path: &str) -> Option<&Arc<Account>> {
        self.account().filter(|_| retention::in_log(path))
    }

    /// The fundamental block of the file system of the root, `f_frsize`.
    ///
    /// # Errors
    ///
    /// The `fstatvfs` that failed.
    pub fn block_size(&self) -> Result<u64, DurableError> {
        let stat = rustix::fs::fstatvfs(&*self.shared.root).map_err(io::Error::from);
        let stat = stat.map_err(self.failed(&[], Step::Stat))?;
        Ok(stat.f_frsize)
    }

    /// The bytes of the file system of the tree that an unprivileged writer can still take, from
    /// `fstatvfs`.
    ///
    /// # Errors
    ///
    /// An `fstatvfs` that failed.
    pub fn free_bytes(&self) -> Result<u64, DurableError> {
        let stat = rustix::fs::fstatvfs(&*self.shared.root).map_err(io::Error::from);
        let stat = stat.map_err(self.failed(&[], Step::Stat))?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }

    /// The device and the inode of the root that the make opened, as its `fstat` saw them.
    #[allow(
        clippy::unnecessary_cast,
        reason = "the type of the device differs between platforms"
    )]
    pub(crate) fn root_identity(&self) -> (u64, u64) {
        (self.shared.key.dev as u64, self.shared.key.ino)
    }

    /// The descriptor of the root, shared: while a holder keeps it, the inode of the root stays,
    /// and no new folder can take its number, so [`Self::root_identity`] names this root alone.
    pub(crate) fn root_held(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.shared.root)
    }

    /// The held descriptor of the root, which every op of the tree goes through: a read that must
    /// see the files that the writes reach lists through it, not through the path of the root.
    pub(crate) fn root_fd(&self) -> BorrowedFd<'_> {
        self.shared.root.as_fd()
    }

    /// Whether a new file at `file` with `len` bytes fits the account: the count of the segment
    /// files and the charge of its writes. Nothing is charged.
    ///
    /// # Errors
    ///
    /// [`DurableError::NoRoom`], with why.
    pub fn fits_new(&self, file: &str, len: u64) -> Result<(), DurableError> {
        let Some(account) = self.account_of(file) else {
            return Ok(());
        };
        let no_room = |why| DurableError::NoRoom {
            path: self.shared.path.join(file),
            why,
        };
        account.may_create(file).map_err(no_room)?;
        account
            .fits(account.write_charge(0, 0, len))
            .map_err(no_room)
    }

    /// The charge of the file at `at` that `file` opened, where an account holds the files of
    /// that path. `fresh` for a file that the op made.
    fn charged(&self, at: &[&str], stat: &rustix::fs::Stat, fresh: bool) -> Option<Charged> {
        let path = at.join("/");
        let account = self.account_of(&path)?;
        let identity = retention::identity(stat);
        let generation = match account.generation(&path) {
            Some(generation) if !fresh && account.identity(generation) == Some(identity) => {
                generation
            }
            _ => account.add(&path, identity, retention::blocks(stat)),
        };
        Some(Charged {
            account: Arc::clone(account),
            generation,
            _hold: account.hold_entry(generation),
            end: AtomicU64::new(u64::try_from(stat.st_size).unwrap_or(0)),
            unsupported: AtomicBool::new(false),
        })
    }

    /// Take the hold that keeps a backup out of this tree, with no wait. `Ok(None)` where a backup
    /// holds it now, so the step waits for its next turn.
    ///
    /// # Errors
    ///
    /// The refusal of the lock where it could not be tried.
    pub fn backups_out(&self) -> Result<Option<BackupsOut>, StoreError> {
        Ok(self.keep_out.try_hold()?.map(|hold| BackupsOut {
            shared: Arc::clone(&self.shared),
            _hold: hold,
        }))
    }

    fn ours(&self, out: &BackupsOut) -> Result<(), DurableError> {
        match Arc::ptr_eq(&out.shared, &self.shared) {
            true => Ok(()),
            false => Err(DurableError::OtherTree {
                path: self.shared.path.clone(),
            }),
        }
    }

    fn under(&self, at: &[&str]) -> PathBuf {
        at.iter()
            .fold(self.shared.path.clone(), |path, part| path.join(part))
    }

    fn failed(&self, at: &[&str], step: Step) -> impl FnOnce(io::Error) -> DurableError {
        let path = self.under(at);
        move |source| DurableError::Failed { path, step, source }
    }

    fn run(&self, at: &[&str], op: Op<'_>) -> Result<Done, DurableError> {
        let step = op.step();
        self.shared.run(op)?.map_err(self.failed(at, step))
    }

    /// Run `op`, where an error that `counts` takes is done. Whether it gave such an error.
    fn run_but(
        &self,
        at: &[&str],
        op: Op<'_>,
        counts: impl Fn(&io::Error) -> bool,
    ) -> Result<bool, DurableError> {
        let step = op.step();
        match self.shared.run(op)? {
            Ok(_) => Ok(false),
            Err(error) if counts(&error) => Ok(true),
            Err(error) => Err(self.failed(at, step)(error)),
        }
    }

    /// Sync a folder. A sync that fails stops the root.
    fn sync(&self, at: &[&str], folder: &OwnedFd) -> Result<(), DurableError> {
        let synced = self.run(at, Op::Sync(folder.as_fd()));
        if let Err(DurableError::Failed { .. }) = synced {
            self.shared.stop();
        }
        synced.map(drop)
    }

    /// Check `parts` and the name `leaf` in it before any op: each folder that stands is one that
    /// the layer trusts, opened as the op opens it. What the leaf is, where its folder stands.
    fn check(&self, parts: &[&str], leaf: Option<&str>) -> Result<Found, DurableError> {
        let mut folder = self
            .shared
            .root
            .try_clone()
            .map_err(self.failed(&[], Step::Open))?;
        for (n, name) in parts.iter().enumerate() {
            let here = &parts[..=n];
            folder = match open_folder(folder.as_fd(), *name, &self.under(here)) {
                Ok(below) => below,
                Err(DurableError::Failed { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    return Ok(Found::Missing);
                }
                Err(error) => return Err(error),
            };
        }
        let Some(leaf) = leaf else {
            return Ok(Found::Folder);
        };
        let at = [parts, &[leaf]].concat();
        #[cfg(test)]
        if hooks::check_fails(&self.under(&at)) {
            return Err(self.failed(&at, Step::Stat)(io::Error::from(Errno::IO)));
        }
        match rustix::fs::statat(&folder, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Found::File,
                FileType::Directory => Found::Folder,
                _ => Found::Other,
            }),
            Err(Errno::NOENT) => Ok(Found::Missing),
            Err(errno) => Err(self.failed(&at, Step::Stat)(io::Error::from(errno))),
        }
    }

    /// Check a file that must be a regular file or missing: what it is.
    fn check_file(&self, parts: &[&str], leaf: &str) -> Result<Found, DurableError> {
        match self.check(parts, Some(leaf))? {
            Found::Folder | Found::Other => Err(DurableError::Untrusted {
                path: self.under(&[parts, &[leaf]].concat()),
                why: Untrusted::NotAFile,
            }),
            found => Ok(found),
        }
    }

    /// Walk down to the folder of `parts`, from the root.
    fn walk(&self, parts: &[&str], how: Walk) -> Result<OwnedFd, DurableError> {
        let mut folder = self
            .shared
            .root
            .try_clone()
            .map_err(self.failed(&[], Step::Open))?;
        for (n, name) in parts.iter().enumerate() {
            let here = &parts[..=n];
            if how == Walk::Make {
                let made = Op::MakeFolder(At(folder.as_fd(), name));
                self.run_but(here, made, |error| {
                    error.kind() == io::ErrorKind::AlreadyExists
                })?;
            }
            let below = open_folder(folder.as_fd(), *name, &self.under(here))?;
            if how != Walk::Open {
                self.sync(&parts[..n], &folder)?;
            }
            folder = below;
        }
        Ok(folder)
    }

    /// Form 4 for folders: each folder of `folder` from the root down, made where it is missing,
    /// then a sync of the folder above it. No sync is skipped.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a folder that the layer does not trust, a stopped
    /// tree, or the syscall that failed.
    pub fn make_folders(&self, folder: &str) -> Result<(), DurableError> {
        self.shared.live()?;
        let parts = parts(folder)?;
        self.check(&parts, None)?;
        self.walk(&parts, Walk::Make).map(drop)
    }

    /// Form 4 for a file: its folders as [`Tree::make_folders`] makes them, the new file, and a
    /// sync of its folder. Only then is there an [`Appending`], so no append counts before the
    /// file and each folder above it are on the disk.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a name that stands, an entry that the layer does not
    /// trust, a stopped tree, or the syscall that failed.
    pub fn create(&self, file: &str) -> Result<Appending, DurableError> {
        self.shared.live()?;
        let (above, name) = split(file)?;
        if !matches!(self.check(&above, Some(name))?, Found::Missing) {
            let source = io::Error::from(io::ErrorKind::AlreadyExists);
            return Err(self.failed(&[&above[..], &[name]].concat(), Step::Create)(
                source,
            ));
        }
        if let Some(account) = self.account_of(file) {
            account
                .may_create(file)
                .map_err(|why| DurableError::NoRoom {
                    path: self.shared.path.join(file),
                    why,
                })?;
        }
        self.opened(&above, name, Walk::Make)
    }

    /// A file that stands and takes appends, such as the open segment at a start. Each folder above
    /// it is synced in its parent, and its own folder after the open, as for a new file.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a file or folder that is missing, an entry that the
    /// layer does not trust, a stopped tree, or the syscall that failed.
    pub fn reopen(&self, file: &str) -> Result<Appending, DurableError> {
        self.shared.live()?;
        let (above, name) = split(file)?;
        if matches!(self.check_file(&above, name)?, Found::Missing) {
            let source = io::Error::from(io::ErrorKind::NotFound);
            return Err(self.failed(&[&above[..], &[name]].concat(), Step::Open)(
                source,
            ));
        }
        self.opened(&above, name, Walk::Sync)
    }

    fn opened(&self, above: &[&str], name: &str, how: Walk) -> Result<Appending, DurableError> {
        let folder = self.walk(above, how)?;
        let op = match how {
            Walk::Make => Op::Create(At(folder.as_fd(), name)),
            Walk::Open | Walk::Sync => Op::Open(At(folder.as_fd(), name)),
        };
        let at = [above, &[name]].concat();
        let (opened, stat) = self.file_of(&at, op)?;
        let charged = self.charged(&at, &stat, matches!(how, Walk::Make));
        self.sync(above, &folder)?;
        Ok(Appending {
            file: opened,
            path: self.under(&at),
            shared: Arc::clone(&self.shared),
            charged,
        })
    }

    /// Run an op that gives a file, and check that it is a regular file. The file and its stat.
    fn file_of(
        &self,
        at: &[&str],
        op: Op<'_>,
    ) -> Result<(OwnedFd, rustix::fs::Stat), DurableError> {
        let step = op.step();
        let file = self.run(at, op)?.file().map_err(self.failed(at, step))?;
        let stat = rustix::fs::fstat(&file).map_err(io::Error::from);
        let stat = stat.map_err(self.failed(at, Step::Stat))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Ok((file, stat)),
            _ => Err(DurableError::Untrusted {
                path: self.under(at),
                why: Untrusted::NotAFile,
            }),
        }
    }

    /// Forms 1 and 2: start to write `file` again, as `<file>.new` in the same folder. A `.new`
    /// that a cut left is cut to nothing and written again.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a folder that is missing, an entry that the layer
    /// does not trust, a stopped tree, or the syscall that failed.
    pub fn rewrite(&self, file: &str) -> Result<Rewrite<'_>, DurableError> {
        self.shared.live()?;
        let (above, name) = split(file)?;
        let new_name = format!("{name}{NEW}");
        parts(&new_name)?;
        self.check_file(&above, name)?;
        let stands = matches!(self.check_file(&above, &new_name)?, Found::File);
        let folder = self.walk(&above, Walk::Sync)?;
        let at = [&above[..], &[new_name.as_str()]].concat();
        let (made, charged) = match stands {
            true => {
                let (opened, stat) = self.file_of(&at, Op::Open(At(folder.as_fd(), &new_name)))?;
                let charged = self.charged(&at, &stat, false);
                if let Some(charged) = &charged {
                    charged.end.store(0, Ordering::Release);
                }
                self.run(&at, Op::Cut(opened.as_fd(), 0))?;
                (opened, charged)
            }
            false => {
                let (made, stat) = self.file_of(&at, Op::Create(At(folder.as_fd(), &new_name)))?;
                let charged = self.charged(&at, &stat, true);
                (made, charged)
            }
        };
        Ok(Rewrite {
            tree: self,
            folder,
            above: above.iter().map(|part| (*part).to_owned()).collect(),
            name: name.to_owned(),
            new_name: new_name.clone(),
            written: Appending {
                file: made,
                path: self.under(&at),
                shared: Arc::clone(&self.shared),
                charged,
            },
            at: 0,
        })
    }

    /// Form 1: write the small file `file` whole, in place of the one that stands.
    ///
    /// # Errors
    ///
    /// As [`Tree::rewrite`] and [`Rewrite::finish`].
    pub fn replace(&self, out: &BackupsOut, file: &str, bytes: &[u8]) -> Result<(), DurableError> {
        self.shared.live()?;
        self.ours(out)?;
        let mut rewrite = self.rewrite(file)?;
        rewrite.write(bytes)?;
        rewrite.finish(out)
    }

    /// Form 5 for a file: unlink it, then sync its folder. A file that is gone already counts as
    /// removed, and the folder is still synced.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a folder that is missing, an entry that the layer
    /// does not trust, a stopped tree, or the syscall that failed.
    pub fn remove(&self, out: &BackupsOut, file: &str) -> Result<(), DurableError> {
        self.shared.live()?;
        self.ours(out)?;
        let (above, name) = split(file)?;
        self.check_file(&above, name)?;
        let folder = self.walk(&above, Walk::Open)?;
        let at = [&above[..], &[name]].concat();
        let unlink = Op::Unlink(At(folder.as_fd(), name));
        let account = self.account_of(file);
        // The gate holds from the retire to the end of the charge, so no read checks its file
        // between them.
        let unlinked = {
            let _gate = account.map(|account| account.closing());
            let retired = account.and_then(|account| account.retire(file));
            let unlinked =
                self.run_but(&at, unlink, |error| error.kind() == io::ErrorKind::NotFound);
            if let (Some(account), Some(generation)) = (account, retired) {
                account.retired(generation, unlinked.is_ok());
            }
            unlinked
        };
        unlinked?;
        self.sync(&above, &folder)
    }

    /// Form 5 for a file that the read of a folder found, by the raw bytes of each part of its
    /// path: a name that is not UTF-8, a name that [`parts`] refuses, or a path past its bound.
    /// Each folder opens as the layer opens one, never through a symbolic link, and is checked.
    /// `listed` is the path that the read gave, with a part that is not UTF-8 in hex after a NUL.
    /// The charge of the file goes from the account by that path, as [`Tree::remove`] takes it,
    /// under the gate of the account. A file that is gone already counts as removed, and the
    /// folder is still synced.
    ///
    /// # Errors
    ///
    /// A folder that is missing or that the layer does not trust, a stopped tree, a hold of
    /// another tree, or the syscall that failed.
    pub(crate) fn remove_raw(
        &self,
        out: &BackupsOut,
        path: &[Vec<u8>],
        listed: &str,
    ) -> Result<(), DurableError> {
        use std::os::unix::ffi::OsStrExt;
        self.shared.live()?;
        self.ours(out)?;
        let Some((leaf, above)) = path.split_last() else {
            return Err(DurableError::BadPath {
                path: listed.to_owned(),
            });
        };
        let lossy: Vec<String> = path
            .iter()
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect();
        let lossy: Vec<&str> = lossy.iter().map(String::as_str).collect();
        let mut folder = self
            .shared
            .root
            .try_clone()
            .map_err(self.failed(&[], Step::Open))?;
        for (n, part) in above.iter().enumerate() {
            let here = self.under(&lossy[..=n]);
            folder = open_folder(folder.as_fd(), std::ffi::OsStr::from_bytes(part), &here)?;
        }
        let account = self.account_of(listed);
        // The gate holds from the retire to the end of the charge, so no read checks its file
        // between them.
        let unlinked = {
            let _gate = account.map(|account| account.closing());
            let retired = account.and_then(|account| account.retire(listed));
            let unlinked = match std::str::from_utf8(leaf) {
                Ok(name) => self
                    .run_but(&lossy, Op::Unlink(At(folder.as_fd(), name)), |error| {
                        error.kind() == io::ErrorKind::NotFound
                    })
                    .map(drop),
                Err(_) => {
                    let entry = std::ffi::OsStr::from_bytes(leaf);
                    match rustix::fs::unlinkat(&folder, entry, AtFlags::empty()) {
                        Ok(()) | Err(Errno::NOENT) => Ok(()),
                        Err(errno) => {
                            Err(self.failed(&lossy, Step::Unlink)(io::Error::from(errno)))
                        }
                    }
                }
            };
            if let (Some(account), Some(generation)) = (account, retired) {
                account.retired(generation, unlinked.is_ok());
            }
            unlinked
        };
        unlinked?;
        self.sync(&lossy[..lossy.len() - 1], &folder)
    }

    /// Form 5 for a set aside: move the file `from` to the name `to`, which no entry may hold, and
    /// make the folders of `to` by form 4 first. Across two folders the move is a hard link, a sync
    /// of the folder of `to`, an unlink of `from` and a sync of its folder, so the new name is on
    /// the disk before the old one can go. In one folder it is one rename that replaces nothing,
    /// then a sync, or the same link and unlink where the file system refuses the flag of that
    /// rename, as NFS, some FUSE file systems and older ZFS do.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a file that is missing, an entry that the layer does
    /// not trust, a stopped tree, or the syscall that failed. After an error, the file can have
    /// both names.
    pub fn set_aside(
        &self,
        out: &BackupsOut,
        from: &str,
        to: &str,
    ) -> Result<SetAside, DurableError> {
        // A stopped tree, or a hold of another tree, refuses before any step of the account.
        self.shared.live()?;
        self.ours(out)?;
        let (out_of, into) = (self.account_of(from), self.account_of(to));
        let Some(account) = out_of.or(into) else {
            return self.move_aside(out, from, to);
        };
        let _gate = account.closing();
        let no_room = |why| DurableError::NoRoom {
            path: self.shared.path.join(to),
            why,
        };
        // A file of the log that takes the name of a segment takes a slot of the count.
        let tracked = out_of.and_then(|account| account.generation(from));
        let to_segment = crate::segment::Place::parse(to).is_some();
        if tracked.is_some()
            && into.is_some()
            && to_segment
            && crate::segment::Place::parse(from).is_none()
        {
            account.may_create(to).map_err(no_room)?;
        }
        let retired = out_of.and_then(|account| account.retire(from));
        // A file that comes into the log from outside it, or that the account does not hold, is
        // charged its blocks and takes its slot before the move. Where the account holds that
        // file at `to` already, as after a move that stopped after its link, the move ends there:
        // the name at `from` goes, which the account never held, and the charge at `to` stays, as
        // after a rename. The end checks the names on the disk again, so a stat that fails keeps
        // both names.
        let admitted = match (retired, into) {
            (None, Some(account)) => {
                let stat = self.stat_file(from)?;
                let identity = retention::identity(&stat);
                let at_to = account.generation(to).and_then(|at| account.identity(at));
                if at_to == Some(identity) {
                    return self.move_aside(out, from, to);
                }
                let admitted = account.admit(to, identity, retention::blocks(&stat));
                Some(admitted.map_err(no_room)?)
            }
            _ => None,
        };
        let moved = self.move_aside(out, from, to);
        let Some(generation) = retired.or(admitted) else {
            return moved;
        };
        // A move that found its new name taken changed no name: the file stays at `from`, an
        // admission goes back, and the entry of the file at `to` stays as it is.
        if matches!(moved, Ok(SetAside::Taken)) {
            account.retired(generation, retired.is_none());
            return moved;
        }
        // The account follows each change of the names that took place, also where the move
        // stopped between its link and its unlink. A name whose stat fails keeps its charge,
        // but never ends the entry of another file at `to`.
        let identity = account.identity(generation);
        let seen = |path: &str| match self.stat_file(path) {
            Ok(stat) => Some(Some(retention::identity(&stat)) == identity),
            Err(DurableError::Failed { source, .. })
                if source.kind() == io::ErrorKind::NotFound =>
            {
                Some(false)
            }
            Err(_) => None,
        };
        let other_at_to = account.generation(to).is_some_and(|at| at != generation);
        let at_to = into.is_some() && seen(to).unwrap_or(!other_at_to);
        match retired {
            Some(generation) => match (seen(from).unwrap_or(true), at_to) {
                (true, true) => {
                    account.retired(generation, false);
                    account.linked(generation, to);
                }
                (false, true) => {
                    account.retired(generation, false);
                    account.renamed(generation, to);
                }
                (at_from, false) => account.retired(generation, !at_from),
            },
            None => account.retired(generation, !at_to),
        }
        moved
    }

    /// The stat of the file `path`, never through a link.
    fn stat_file(&self, path: &str) -> Result<rustix::fs::Stat, DurableError> {
        let (above, name) = split(path)?;
        let folder = self.walk(&above, Walk::Open)?;
        let at = [&above[..], &[name]].concat();
        #[cfg(test)]
        if hooks::stat_fails(&self.under(&at)) {
            return Err(self.failed(&at, Step::Stat)(io::Error::from(Errno::IO)));
        }
        rustix::fs::statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| self.failed(&at, Step::Stat)(io::Error::from(errno)))
    }

    /// [`Self::set_aside`], with no account.
    fn move_aside(&self, out: &BackupsOut, from: &str, to: &str) -> Result<SetAside, DurableError> {
        self.shared.live()?;
        self.ours(out)?;
        let (from_above, from_name) = split(from)?;
        let (to_above, to_name) = split(to)?;
        let at = [&from_above[..], &[from_name]].concat();
        if !matches!(self.check_file(&from_above, from_name)?, Found::File) {
            let source = io::Error::from(io::ErrorKind::NotFound);
            return Err(self.failed(&at, Step::Link)(source));
        }
        match self.check(&to_above, Some(to_name))? {
            Found::Missing => {}
            // A move that stopped after its link: `to` is this file. The name at `to` is made
            // durable before the name at `from` goes, as the link of a move does.
            Found::File if self.one_file(from, to) => {
                let to_folder = self.walk(&to_above, Walk::Open)?;
                self.sync(&to_above, &to_folder)?;
                let from_folder = self.walk(&from_above, Walk::Open)?;
                self.run(&at, Op::Unlink(At(from_folder.as_fd(), from_name)))?;
                self.sync(&from_above, &from_folder)?;
                return Ok(SetAside::Moved);
            }
            Found::File | Found::Folder | Found::Other => return Ok(SetAside::Taken),
        }
        let from_folder = self.walk(&from_above, Walk::Open)?;
        let to_folder = self.walk(&to_above, Walk::Make)?;
        let (old, new) = (
            At(from_folder.as_fd(), from_name),
            At(to_folder.as_fd(), to_name),
        );
        let taken = |error: &io::Error| error.kind() == io::ErrorKind::AlreadyExists;
        if from_above == to_above {
            match self.shared.run(Op::Rename(old, new, false))? {
                Ok(_) => return self.sync(&to_above, &to_folder).map(|()| SetAside::Moved),
                Err(error) if taken(&error) => return Ok(SetAside::Taken),
                Err(error) if is(&error, &[Errno::INVAL, Errno::NOSYS]) => {}
                Err(error) => return Err(self.failed(&at, Step::Rename)(error)),
            }
        }
        if self.run_but(&at, Op::Link(old, new), taken)? {
            return Ok(SetAside::Taken);
        }
        self.sync(&to_above, &to_folder)?;
        self.run(&at, Op::Unlink(old))?;
        self.sync(&from_above, &from_folder)?;
        Ok(SetAside::Moved)
    }

    /// Whether `one` and `two` are one file: the same device and inode. A stat that fails says no,
    /// so a name that the layer cannot measure is never taken for the file.
    fn one_file(&self, one: &str, two: &str) -> bool {
        let identity = |path| {
            self.stat_file(path)
                .ok()
                .map(|stat| retention::identity(&stat))
        };
        matches!((identity(one), identity(two)), (Some(one), Some(two)) if one == two)
    }

    /// The second name `to` for the file `from`, by a hard link, with no unlink: the caller then
    /// replaces `from` by form 2, so the file is never lost. It makes the folders of `to` by form
    /// 4 first, and syncs the folder of `to` after the link. Where `to` holds the file already, as
    /// after a cut between the link and the replace, it syncs that folder and gives
    /// [`SetAside::Moved`]. Another entry at `to` gives [`SetAside::Taken`]. Where `to` is in the
    /// account and `from` is not, the account admits the file at `to` before the link.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a file that is missing, an entry that the layer does
    /// not trust, a stopped tree, no room in the account, or the syscall that failed.
    pub fn link_aside(
        &self,
        out: &BackupsOut,
        from: &str,
        to: &str,
    ) -> Result<SetAside, DurableError> {
        self.shared.live()?;
        self.ours(out)?;
        let into = self
            .account_of(to)
            .filter(|_| self.account_of(from).is_none());
        let Some(account) = into else {
            return self.link_only(from, to);
        };
        let _gate = account.closing();
        let stat = self.stat_file(from)?;
        let identity = retention::identity(&stat);
        let at_to = account.generation(to).and_then(|at| account.identity(at));
        if at_to == Some(identity) {
            return self.link_only(from, to);
        }
        let no_room = |why| DurableError::NoRoom {
            path: self.shared.path.join(to),
            why,
        };
        let generation = account
            .admit(to, identity, retention::blocks(&stat))
            .map_err(no_room)?;
        let linked = self.link_only(from, to);
        let stands = match &linked {
            Ok(SetAside::Moved) => true,
            Ok(SetAside::Taken) => false,
            // A link that failed can still have taken place: the name keeps its charge where its
            // stat cannot say.
            Err(_) => self.stat_file(to).map_or_else(
                |error| !matches!(&error, DurableError::Failed { source, .. } if source.kind() == io::ErrorKind::NotFound),
                |stat| retention::identity(&stat) == identity,
            ),
        };
        account.retired(generation, !stands);
        linked
    }

    /// [`Self::link_aside`], with no account.
    fn link_only(&self, from: &str, to: &str) -> Result<SetAside, DurableError> {
        self.shared.live()?;
        let (from_above, from_name) = split(from)?;
        let (to_above, to_name) = split(to)?;
        let at = [&from_above[..], &[from_name]].concat();
        if !matches!(self.check_file(&from_above, from_name)?, Found::File) {
            let source = io::Error::from(io::ErrorKind::NotFound);
            return Err(self.failed(&at, Step::Link)(source));
        }
        match self.check(&to_above, Some(to_name))? {
            Found::Missing => {}
            Found::File if self.one_file(from, to) => {
                let to_folder = self.walk(&to_above, Walk::Open)?;
                self.sync(&to_above, &to_folder)?;
                return Ok(SetAside::Moved);
            }
            Found::File | Found::Folder | Found::Other => return Ok(SetAside::Taken),
        }
        let from_folder = self.walk(&from_above, Walk::Open)?;
        let to_folder = self.walk(&to_above, Walk::Make)?;
        let (old, new) = (
            At(from_folder.as_fd(), from_name),
            At(to_folder.as_fd(), to_name),
        );
        let taken = |error: &io::Error| error.kind() == io::ErrorKind::AlreadyExists;
        if self.run_but(&at, Op::Link(old, new), taken)? {
            return Ok(SetAside::Taken);
        }
        self.sync(&to_above, &to_folder)?;
        Ok(SetAside::Moved)
    }

    /// Form 5 for a folder: `rmdir`, then a sync of the folder above it. A folder that is gone
    /// already counts as removed, and the folder above is still synced. The root never goes.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, an entry that the layer does not trust, a stopped
    /// tree, or the syscall that failed.
    pub fn remove_folder(&self, out: &BackupsOut, folder: &str) -> Result<Removal, DurableError> {
        self.shared.live()?;
        self.ours(out)?;
        let (above, name) = split(folder)?;
        let at = [&above[..], &[name]].concat();
        if let Found::File | Found::Other = self.check(&above, Some(name))? {
            let why = Untrusted::NotAFolder;
            return Err(DurableError::Untrusted {
                path: self.under(&at),
                why,
            });
        }
        let holder = self.walk(&above, Walk::Open)?;
        let not_empty = [Errno::NOTEMPTY, Errno::EXIST];
        match self
            .shared
            .run(Op::RemoveFolder(At(holder.as_fd(), name)))?
        {
            Err(error) if is(&error, &not_empty) => return Ok(Removal::NotEmpty),
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(self.failed(&at, Step::RemoveFolder)(error));
            }
            Ok(_) | Err(_) => {}
        }
        self.sync(&above, &holder)?;
        Ok(Removal::Removed)
    }
}

/// Why the folder `name` in `parent` is not one that the layer trusts, where it stands.
fn trust(
    parent: BorrowedFd<'_>,
    name: &str,
    path: &Path,
) -> Result<Option<Untrusted>, DurableError> {
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(folder_trust(&stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(DurableError::Failed {
            path: path.to_path_buf(),
            step: Step::Stat,
            source: io::Error::from(errno),
        }),
    }
}

/// Open the folder `name` in `parent`, never through a symbolic link, and check it.
fn open_folder(
    parent: BorrowedFd<'_>,
    name: impl rustix::path::Arg,
    path: &Path,
) -> Result<OwnedFd, DurableError> {
    let failed = |step, errno| DurableError::Failed {
        path: path.to_path_buf(),
        step,
        source: io::Error::from(errno),
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let folder = rustix::fs::openat(parent, name, flags, Mode::empty())
        .map_err(|errno| failed(Step::Open, errno))?;
    let stat = rustix::fs::fstat(&folder).map_err(|errno| failed(Step::Stat, errno))?;
    match folder_trust(&stat) {
        Some(why) => Err(DurableError::Untrusted {
            path: path.to_path_buf(),
            why,
        }),
        None => Ok(folder),
    }
}

/// A file that takes appends: written at an offset, never with `O_APPEND`, and synced with
/// `fdatasync`. Only [`Tree::create`] and [`Tree::reopen`] make one, after the syncs of its
/// folders. The offsets of the writer are its own. Once its tree stops, each op refuses.
pub struct Appending {
    file: OwnedFd,
    path: PathBuf,
    shared: Arc<Shared>,
    /// The charge of the file in the account of the log, where it has one.
    charged: Option<Charged>,
}

/// A file of the log in the account: its entry, and the blocks that it holds from its start.
struct Charged {
    account: Arc<Account>,
    generation: u64,
    /// The hold of the entry, which keeps its charge while this descriptor lives. The descriptor of
    /// the file drops first, as the field before this one.
    _hold: Option<retention::Hold>,
    /// The end of the blocks that the file holds from its start, as this descriptor knows it: its
    /// size at the open, and the end of each `fallocate` since then.
    end: AtomicU64,
    /// The file system gave no `fallocate`, so each write allocates its own blocks.
    unsupported: AtomicBool,
}

impl fmt::Debug for Appending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Appending")
            .field("path", &self.path)
            .finish()
    }
}

impl Appending {
    /// The file on the disk.
    #[must_use]
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn failed(&self, step: Step) -> impl FnOnce(io::Error) -> DurableError {
        let path = self.path.clone();
        move |source| DurableError::Failed { path, step, source }
    }

    fn run(&self, op: Op<'_>) -> Result<(), DurableError> {
        let step = op.step();
        self.shared.run(op)?.map(drop).map_err(self.failed(step))
    }

    fn no_room(&self, why: NoRoom) -> DurableError {
        DurableError::NoRoom {
            path: self.path.clone(),
            why,
        }
    }

    /// The account and the entry of the file, where it has a charge.
    #[must_use]
    pub fn charge(&self) -> Option<(&Arc<Account>, u64)> {
        self.charged
            .as_ref()
            .map(|charged| (&charged.account, charged.generation))
    }

    /// Whether a write from `at` for `len` bytes fits the account. Nothing is charged.
    ///
    /// # Errors
    ///
    /// [`DurableError::NoRoom`], with why.
    pub fn fits(&self, at: u64, len: u64) -> Result<(), DurableError> {
        let Some(charged) = &self.charged else {
            return Ok(());
        };
        let end = charged.end.load(Ordering::Acquire);
        let bytes = charged.account.write_charge(end, at, len);
        charged.account.fits(bytes).map_err(|why| self.no_room(why))
    }

    /// Charge a write from `at` for `len` bytes, and allocate the blocks of the range past the
    /// blocks that the file holds with `fallocate`, so the write allocates no block itself.
    fn before_write(&self, at: u64, len: u64) -> Result<(), DurableError> {
        let Some(charged) = &self.charged else {
            return Ok(());
        };
        let end = charged.end.load(Ordering::Acquire);
        let to = at.saturating_add(len);
        let bytes = charged.account.write_charge(end, at, len);
        charged
            .account
            .take(charged.generation, bytes)
            .map_err(|why| self.no_room(why))?;
        if to > end {
            if !charged.unsupported.load(Ordering::Acquire) {
                match self
                    .shared
                    .run(Op::Allocate(self.file.as_fd(), end, to - end))?
                {
                    Ok(_) => {}
                    Err(error) if unsupported(&error) => {
                        charged.unsupported.store(true, Ordering::Release);
                    }
                    // The file system gave no block and the write did not run: the charge of this
                    // write goes back, so a wait for room does not fill the account.
                    Err(error) if is(&error, ROOM_REFUSALS) => {
                        charged.account.untake(charged.generation, bytes);
                        return Err(self.failed(Step::Allocate)(error));
                    }
                    Err(error) => return Err(self.failed(Step::Allocate)(error)),
                }
            }
            charged.end.store(to, Ordering::Release);
        }
        Ok(())
    }

    /// Charge one more write of the same range, past a short write.
    fn again(&self, at: u64, len: u64) -> Result<(), DurableError> {
        let Some(charged) = &self.charged else {
            return Ok(());
        };
        let end = charged.end.load(Ordering::Acquire);
        let bytes = charged.account.write_charge(end, at, len);
        // Bytes of the range can be on the disk already, so this is a failed write and not a
        // refusal that changed nothing. A refusal that a prune can end keeps the kind of a full
        // disk, so a caller can wait for room.
        charged
            .account
            .take(charged.generation, bytes)
            .map_err(|why| {
                let kind = match why {
                    NoRoom::Bound | NoRoom::Count | NoRoom::Overrun => io::ErrorKind::StorageFull,
                    NoRoom::Unmeasured | NoRoom::Gone => io::ErrorKind::Other,
                };
                self.failed(Step::Write)(io::Error::new(kind, why))
            })
    }

    /// Settle the charge of the file after a sync of it that worked: its blocks, measured.
    fn settle(&self) {
        if let Some(charged) = &self.charged {
            charged.account.settle_file(charged.generation, &self.file);
        }
    }

    /// The size of the file.
    ///
    /// # Errors
    ///
    /// The `fstat` that failed.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        allow(dead_code, reason = "the tests and the benches read it")
    )]
    pub fn size(&self) -> Result<u64, DurableError> {
        self.shared.live()?;
        let stat = rustix::fs::fstat(&self.file).map_err(io::Error::from);
        let stat = stat.map_err(self.failed(Step::Stat))?;
        Ok(u64::try_from(stat.st_size).unwrap_or(0))
    }

    /// Write `bytes` at `at`, in as many writes as the system takes. A write that takes no byte is
    /// an error. After an error, a part of the bytes can be in the file.
    ///
    /// # Errors
    ///
    /// A stopped tree, or the write that failed.
    pub fn write_at(&self, at: u64, bytes: &[u8]) -> Result<(), DurableError> {
        self.shared.live()?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.before_write(at, len)?;
        let mut done = 0;
        while done < bytes.len() {
            let offset = at.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
            if done > 0 {
                self.again(offset, len.saturating_sub(u64::try_from(done).unwrap_or(0)))?;
            }
            let error =
                match self
                    .shared
                    .run(Op::Write(self.file.as_fd(), offset, &bytes[done..]))?
                {
                    Ok(Done::Wrote(n)) if n > 0 => {
                        done += n;
                        continue;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(_) => io::Error::from(io::ErrorKind::WriteZero),
                    Err(error) => error,
                };
            return Err(self.failed(Step::Write)(error));
        }
        Ok(())
    }

    /// Form 3: put the writes before it on the disk, with `fdatasync`. After an error, the state of
    /// each write since the last sync that ended well is not known, also after a later sync.
    ///
    /// # Errors
    ///
    /// A stopped tree, or the sync that failed.
    pub fn sync_data(&self) -> Result<(), DurableError> {
        self.run(Op::SyncData(self.file.as_fd()))?;
        self.settle();
        Ok(())
    }

    /// Cut the file at `len`, with `ftruncate`.
    ///
    /// # Errors
    ///
    /// A stopped tree, or the cut that failed.
    pub fn cut(&self, len: u64) -> Result<(), DurableError> {
        if let Some(charged) = &self.charged {
            charged.end.fetch_min(len, Ordering::AcqRel);
        }
        self.run(Op::Cut(self.file.as_fd(), len))
    }

    /// Whether the room up to `to` and then a write from `at` for `len` bytes fit the account
    /// together, where an account holds the file. A room that fits alone can leave no room for the
    /// write of the frame that asked for it: the frame then allocates its own range alone.
    #[must_use]
    pub fn fits_room(&self, to: u64, at: u64, len: u64) -> bool {
        let Some(charged) = &self.charged else {
            return true;
        };
        if charged.unsupported.load(Ordering::Acquire) {
            return true;
        }
        let end = charged.end.load(Ordering::Acquire);
        let room = match to > end {
            true => charged.account.allocation_charge(end, to),
            false => 0,
        };
        let write = charged.account.write_charge(end.max(to), at, len);
        charged.account.fits(room.saturating_add(write)).is_ok()
    }

    /// Give the file room from `at` for `len` bytes, with `fallocate` and `FALLOC_FL_KEEP_SIZE`:
    /// the size stays, and the file system allocates the room in one run.
    ///
    /// # Errors
    ///
    /// A stopped tree, or the call that failed, such as for want of room. A file system with no
    /// such call is no error: it gives [`Room::Unsupported`].
    pub fn allocate(&self, at: u64, len: u64) -> Result<Room, DurableError> {
        let (at, len, charge) = match &self.charged {
            Some(charged) => {
                let end = charged.end.load(Ordering::Acquire);
                let to = at.saturating_add(len);
                let unsupported = charged.unsupported.load(Ordering::Acquire);
                match (to <= end, unsupported) {
                    (_, true) => return Ok(Room::Unsupported),
                    (true, false) => return Ok(Room::Given),
                    (false, false) => {}
                }
                let bytes = charged.account.allocation_charge(end, to);
                charged
                    .account
                    .take(charged.generation, bytes)
                    .map_err(|why| self.no_room(why))?;
                // From the end of the blocks that the file holds, so they stay one run from its
                // start.
                (end, to - end, bytes)
            }
            None => (at, len, 0),
        };
        let allocated = self.shared.run(Op::Allocate(self.file.as_fd(), at, len))?;
        if let Some(charged) = &self.charged {
            match &allocated {
                Ok(_) => charged.end.store(at.saturating_add(len), Ordering::Release),
                // No block was given: the end stays, so each later write is charged its own data
                // blocks, and the measure after its sync settles the charge of this call.
                Err(error) if unsupported(error) => {
                    charged.unsupported.store(true, Ordering::Release);
                }
                // The file system refused the room: no block was given, so the charge of this
                // call goes back, and a wait for room does not fill the account.
                Err(error) if is(error, ROOM_REFUSALS) => {
                    charged.account.untake(charged.generation, charge);
                }
                Err(_) => {}
            }
        }
        match allocated {
            Ok(_) => Ok(Room::Given),
            Err(error) if unsupported(&error) => Ok(Room::Unsupported),
            Err(error) => Err(self.failed(Step::Allocate)(error)),
        }
    }
}

/// A file written again as `<name>.new`, renamed over `<name>` at its end (forms 1 and 2). One
/// that is dropped before its end leaves the `.new`, which the start deletes.
pub struct Rewrite<'t> {
    tree: &'t Tree,
    folder: OwnedFd,
    above: Vec<String>,
    name: String,
    new_name: String,
    written: Appending,
    at: u64,
}

impl fmt::Debug for Rewrite<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rewrite")
            .field("path", &self.written.path)
            .finish()
    }
}

impl Rewrite<'_> {
    /// Write `bytes` after the bytes before them.
    ///
    /// # Errors
    ///
    /// A stopped tree, or the write that failed.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), DurableError> {
        self.written.write_at(self.at, bytes)?;
        self.at = self
            .at
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    /// Sync the new file, rename it over the file, and sync the folder. After an error, the file
    /// on the disk is the old one or the new one, whole.
    ///
    /// # Errors
    ///
    /// A hold of another tree, a stopped tree, or the syscall that failed.
    pub fn finish(self, out: &BackupsOut) -> Result<(), DurableError> {
        self.tree.ours(out)?;
        self.written.run(Op::Sync(self.written.file.as_fd()))?;
        self.written.settle();
        let above: Vec<&str> = self.above.iter().map(String::as_str).collect();
        let at = [&above[..], &[self.name.as_str()]].concat();
        let (old, new) = (
            At(self.folder.as_fd(), &self.new_name),
            At(self.folder.as_fd(), &self.name),
        );
        let path = at.join("/");
        let account = self.tree.account_of(&path);
        let renamed = {
            let _gate = account.map(|account| account.closing());
            let replaced = account.and_then(|account| account.retire(&path));
            let renamed = self.tree.run(&at, Op::Rename(old, new, true));
            if let Some(account) = account {
                if let (Ok(_), Some((_, generation))) = (&renamed, self.written.charge()) {
                    account.renamed(generation, &path);
                }
                if let Some(replaced) = replaced {
                    account.retired(replaced, renamed.is_ok());
                }
            }
            renamed
        };
        renamed?;
        self.tree.sync(&above, &self.folder)
    }
}

/// The hook of a build with no tests: each op goes to the disk as it is.
#[cfg(not(test))]
mod hooks {
    use std::io;
    use std::path::Path;

    use super::{Done, Op, perform};

    pub(super) struct Hooks;

    impl Hooks {
        pub(super) const fn of(_: &Path) -> Self {
            Self
        }

        pub(super) fn run(&self, op: Op<'_>) -> io::Result<Done> {
            perform(op)
        }

        pub(super) const fn walks_folders(&self) -> bool {
            false
        }

        pub(super) fn kernel_release(&self) -> Option<String> {
            super::kernel_release()
        }
    }
}
