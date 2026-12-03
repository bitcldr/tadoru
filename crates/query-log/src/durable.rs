//! The layer of files that every write of the segment log goes through, and the durable forms of
//! a new file, a new folder and an append.
//!
//! A change of a folder is on the disk only after an `fsync` of that folder: a new file and a new
//! folder. A write is on the disk only after an `fsync` or an `fdatasync` of its file. Before that,
//! a power cut can keep any part of the writes, in any order. So:
//!
//! - An append writes whole frames at the end of the data of a file, then syncs it with
//!   `fdatasync` ([`Appending`]).
//! - A new file or folder is made, then the folder that holds it is synced ([`Tree::make_folders`],
//!   [`Tree::create`]). Each sync runs also where the folder stands already, because a process
//!   that was cut can have made it and not synced it.
//!
//! Each syscall that changes the tree is one [`Op`], and [`perform`] does each one. The hook of the
//! tests sees each op on its way, so it can record it, fail it, or hold it.
//!
//! The layer walks each path one name at a time and never follows a symbolic link.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::StoreError;
use crate::keep_out::{Hold, KeepBackupsOut};

#[cfg(test)]
pub(crate) mod hooks;
#[cfg(test)]
pub(crate) mod images;

#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod tests;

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
    Cut,
    Allocate,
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
            Self::Cut => "ftruncate",
            Self::Allocate => "fallocate",
        })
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
}

/// The proof that no backup copies the tree now: `prune.lock` held exclusive, until it drops. Only
/// [`Tree::backups_out`] makes one, for its own tree.
pub struct BackupsOut<'t> {
    tree: &'t Tree,
    _hold: Hold,
}

impl fmt::Debug for BackupsOut<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupsOut")
            .field("tree", &self.tree.shared.path)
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
    Cut(BorrowedFd<'a>, u64),
    Allocate(BorrowedFd<'a>, u64, u64),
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
            Self::Cut(..) => Step::Cut,
            Self::Allocate(..) => Step::Allocate,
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
    let nothing = |()| Done::Nothing;
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let done = match op {
        Op::MakeFolder(At(folder, name)) => fs::mkdirat(folder, name, Mode::RWXU).map(nothing),
        Op::Create(At(folder, name)) => {
            let made = flags | OFlags::CREATE | OFlags::EXCL;
            fs::openat(folder, name, made, Mode::RUSR | Mode::WUSR).map(Done::File)
        }
        Op::Open(At(folder, name)) => {
            fs::openat(folder, name, flags, Mode::empty()).map(Done::File)
        }
        Op::Write(file, at, bytes) => rustix::io::pwrite(file, bytes, at).map(Done::Wrote),
        Op::SyncData(file) => sync_data(file).map(nothing),
        Op::Sync(file) => fs::fsync(file).map(nothing),
        Op::Cut(file, len) => fs::ftruncate(file, len).map(nothing),
        Op::Allocate(file, at, len) => allocate(file, at, len).map(nothing),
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

/// Room past the end of the file, with no change of its size.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn allocate(file: BorrowedFd<'_>, at: u64, len: u64) -> rustix::io::Result<()> {
    rustix::fs::fallocate(file, rustix::fs::FallocateFlags::KEEP_SIZE, at, len)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn allocate(_: BorrowedFd<'_>, _: u64, _: u64) -> rustix::io::Result<()> {
    Err(Errno::NOSYS)
}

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

/// What a tree and each file that it opened share: the root, its descriptor and the hook.
struct Shared {
    path: PathBuf,
    root: Arc<OwnedFd>,
    hooks: hooks::Hooks,
}

impl Shared {
    fn run(&self, op: Op<'_>) -> io::Result<Done> {
        self.hooks.run(op)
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
    /// `parent`, always, and open it. `keep_out` is the hold of `prune.lock` that keeps a backup
    /// out while a step moves or removes a file.
    ///
    /// # Errors
    ///
    /// A name that is not one name, or the syscall that failed.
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
        let hooks = hooks::Hooks::of(&path);
        let made = hooks.run(Op::MakeFolder(At(holder.as_fd(), name)));
        if let Err(error) = made
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(failed(&path, Step::MakeFolder)(error));
        }
        let root = open_folder(holder.as_fd(), name, &path)?;
        let synced = hooks.run(Op::Sync(holder.as_fd()));
        synced.map_err(failed(parent, Step::Sync))?;
        let root = Arc::new(root);
        Ok(Self {
            shared: Arc::new(Shared { path, root, hooks }),
            keep_out,
        })
    }

    /// The root on the disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Take the hold that keeps a backup out of this tree, with no wait. `Ok(None)` where a backup
    /// holds it now, so the step waits for its next turn.
    ///
    /// # Errors
    ///
    /// The refusal of the lock where it could not be tried.
    pub fn backups_out(&self) -> Result<Option<BackupsOut<'_>>, StoreError> {
        Ok(self.keep_out.try_hold()?.map(|hold| BackupsOut {
            tree: self,
            _hold: hold,
        }))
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
        self.shared.run(op).map_err(self.failed(at, step))
    }

    /// Run `op`, where an error that `counts` takes is done. Whether it gave such an error.
    fn run_but(
        &self,
        at: &[&str],
        op: Op<'_>,
        counts: impl Fn(&io::Error) -> bool,
    ) -> Result<bool, DurableError> {
        let step = op.step();
        match self.shared.run(op) {
            Ok(_) => Ok(false),
            Err(error) if counts(&error) => Ok(true),
            Err(error) => Err(self.failed(at, step)(error)),
        }
    }

    fn sync(&self, at: &[&str], folder: &OwnedFd) -> Result<(), DurableError> {
        self.run(at, Op::Sync(folder.as_fd())).map(drop)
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
            let below = open_folder(folder.as_fd(), name, &self.under(here))?;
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
    /// A path that is not one of the store, or the syscall that failed.
    pub fn make_folders(&self, folder: &str) -> Result<(), DurableError> {
        self.walk(&parts(folder)?, Walk::Make).map(drop)
    }

    /// Form 4 for a file: its folders as [`Tree::make_folders`] makes them, the new file, and a
    /// sync of its folder. Only then is there an [`Appending`], so no append counts before the
    /// file and each folder above it are on the disk.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a name that stands, or the syscall that failed.
    pub fn create(&self, file: &str) -> Result<Appending, DurableError> {
        let (above, name) = split(file)?;
        self.opened(&above, name, Walk::Make)
    }

    /// A file that stands and takes appends, such as the open segment at a start. Each folder above
    /// it is synced in its parent, and its own folder after the open, as for a new file.
    ///
    /// # Errors
    ///
    /// A path that is not one of the store, a file or folder that is missing, or the syscall that
    /// failed.
    pub fn reopen(&self, file: &str) -> Result<Appending, DurableError> {
        let (above, name) = split(file)?;
        self.opened(&above, name, Walk::Sync)
    }

    fn opened(&self, above: &[&str], name: &str, how: Walk) -> Result<Appending, DurableError> {
        let folder = self.walk(above, how)?;
        let op = match how {
            Walk::Make => Op::Create(At(folder.as_fd(), name)),
            Walk::Open | Walk::Sync => Op::Open(At(folder.as_fd(), name)),
        };
        let at = [above, &[name]].concat();
        let opened = self.file_of(&at, op)?;
        self.sync(above, &folder)?;
        Ok(Appending {
            file: opened,
            path: self.under(&at),
            shared: Arc::clone(&self.shared),
        })
    }

    /// Run an op that gives a file.
    fn file_of(&self, at: &[&str], op: Op<'_>) -> Result<OwnedFd, DurableError> {
        let step = op.step();
        self.run(at, op)?.file().map_err(self.failed(at, step))
    }
}

/// Open the folder `name` in `parent`, never through a symbolic link.
fn open_folder(parent: BorrowedFd<'_>, name: &str, path: &Path) -> Result<OwnedFd, DurableError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(parent, name, flags, Mode::empty()).map_err(|errno| DurableError::Failed {
        path: path.to_path_buf(),
        step: Step::Open,
        source: io::Error::from(errno),
    })
}

/// A file that takes appends: written at an offset, never with `O_APPEND`, and synced with
/// `fdatasync`. Only [`Tree::create`] and [`Tree::reopen`] make one, after the syncs of its
/// folders. The offsets of the writer are its own.
pub struct Appending {
    file: OwnedFd,
    path: PathBuf,
    shared: Arc<Shared>,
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
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn failed(&self, step: Step) -> impl FnOnce(io::Error) -> DurableError {
        let path = self.path.clone();
        move |source| DurableError::Failed { path, step, source }
    }

    fn run(&self, op: Op<'_>) -> Result<(), DurableError> {
        let step = op.step();
        self.shared.run(op).map(drop).map_err(self.failed(step))
    }

    /// The size of the file.
    ///
    /// # Errors
    ///
    /// The `fstat` that failed.
    pub fn size(&self) -> Result<u64, DurableError> {
        let stat = rustix::fs::fstat(&self.file).map_err(io::Error::from);
        let stat = stat.map_err(self.failed(Step::Stat))?;
        Ok(u64::try_from(stat.st_size).unwrap_or(0))
    }

    /// Write `bytes` at `at`, in as many writes as the system takes. A write that takes no byte is
    /// an error. After an error, a part of the bytes can be in the file.
    ///
    /// # Errors
    ///
    /// The write that failed.
    pub fn write_at(&self, at: u64, bytes: &[u8]) -> Result<(), DurableError> {
        let mut done = 0;
        while done < bytes.len() {
            let offset = at.saturating_add(u64::try_from(done).unwrap_or(u64::MAX));
            let error = match self
                .shared
                .run(Op::Write(self.file.as_fd(), offset, &bytes[done..]))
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
    /// The sync that failed.
    pub fn sync_data(&self) -> Result<(), DurableError> {
        self.run(Op::SyncData(self.file.as_fd()))
    }

    /// Cut the file at `len`, with `ftruncate`.
    ///
    /// # Errors
    ///
    /// The cut that failed.
    pub fn cut(&self, len: u64) -> Result<(), DurableError> {
        self.run(Op::Cut(self.file.as_fd(), len))
    }

    /// Give the file room from `at` for `len` bytes, with `fallocate` and `FALLOC_FL_KEEP_SIZE`:
    /// the size stays, and the file system allocates the room in one run.
    ///
    /// # Errors
    ///
    /// The call that failed, such as for want of room. A file system with no such call is no
    /// error: it gives [`Room::Unsupported`].
    pub fn allocate(&self, at: u64, len: u64) -> Result<Room, DurableError> {
        match self.shared.run(Op::Allocate(self.file.as_fd(), at, len)) {
            Ok(_) => Ok(Room::Given),
            Err(error) if unsupported(&error) => Ok(Room::Unsupported),
            Err(error) => Err(self.failed(Step::Allocate)(error)),
        }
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
    }
}
