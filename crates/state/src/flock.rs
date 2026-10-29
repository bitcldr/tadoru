//! The `flock` of an empty lock file in the state root, such as `prune.lock`.
//!
//! The kernel lets a hold go when the last open file description of it closes. That is the end of
//! the process that holds it, by any means, unless the process forked after it took the hold: a
//! child keeps the description open, and with it the lock, until the child ends or runs another
//! program. Each open is `O_CLOEXEC`, which helps only at an exec. So no code that holds one of
//! these locks starts another process while it holds it.
//!
//! A `flock` holds an inode and not a name, so the file is never replaced while it is in use:
//!
//! - each open follows no link, and refuses a file that is not a regular one;
//! - a hold that waited checks that the name still names the inode it locked, and opens the name
//!   again where it does not, up to [`TRIES`] times;
//! - no archive holds one of these files, and no backup writes its archive into the state root.
//!
//! The file is empty, and it is opened read only, which a `flock` needs and nothing more. So the
//! user of the server and root can both lock it, whoever made it.

use std::os::fd::OwnedFd;
use std::path::Path;

use crate::error::StoreError;

/// The mode of a lock file: readable by all, because a `flock` needs a file that is open, and
/// nothing more.
const MODE: u32 = 0o644;

/// How many times a hold opens the file again where another file took its name while it waited.
const TRIES: usize = 3;

/// A lock file, by its name in the state root and the words that its errors use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LockFile {
    /// The name of the file in the state root.
    pub(crate) name: &'static str,
    /// What the lock is, as an error names it: "the lock of the prune".
    pub(crate) noun: &'static str,
    /// The operation of a failed `flock`, as an error names it: "taking the lock of the prune".
    pub(crate) taking: &'static str,
    /// What an error says of a file that replaced it while a hold waited: who makes it.
    pub(crate) made_by: &'static str,
}

/// How a hold takes the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Shared, waiting for an exclusive hold.
    Shared,
    /// Exclusive, waiting for every hold.
    Exclusive,
    /// Exclusive, with no wait.
    ExclusiveNow,
}

/// What a hold found.
#[derive(Debug)]
pub(crate) enum Found {
    /// The open file whose `flock` is the hold.
    Held(OwnedFd),
    /// Another process holds the lock, and this hold does not wait.
    Busy,
    /// The file is not there.
    Missing,
}

#[cfg(test)]
thread_local! {
    /// Told once, where a test set it, when a hold of this thread finds the lock busy and is about
    /// to wait for it.
    pub(crate) static BLOCKED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Make the lock file where it is missing, with mode 0644 whatever the umask. A file that this
/// user owns gets mode 0644 again. A link in its place, and a file that is not a regular one, are
/// refused. Two makers at once make one file, because the create is not exclusive.
pub(crate) fn make(state_root: &Path, lock: LockFile) -> Result<(), StoreError> {
    use rustix::fs::OFlags;
    let path = state_root.join(lock.name);
    let directory = directory(state_root)?;
    let file = rustix::fs::openat(
        &directory,
        lock.name,
        OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        crate::open::rustix_mode(MODE),
    )
    .map_err(|error| refused_open(&path, lock, error))?;
    let stat = regular(&file, &path, lock)?;
    if stat.st_uid == rustix::process::geteuid().as_raw() {
        rustix::fs::fchmod(&file, crate::open::rustix_mode(MODE))
            .map_err(|error| StoreError::unopenable(&path, &error))?;
    }
    Ok(())
}

/// The state root, opened as a directory to open the lock file in.
fn directory(state_root: &Path) -> Result<OwnedFd, StoreError> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        state_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| StoreError::unopenable(state_root, &error))
}

/// Take `lock` as `how` says. A hold that waits runs `waiting` first.
pub(crate) fn hold(
    state_root: &Path,
    lock: LockFile,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Found, StoreError> {
    use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
    let path = state_root.join(lock.name);
    let directory = directory(state_root)?;
    for _ in 0..TRIES {
        let file = match rustix::fs::openat(
            &directory,
            lock.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(rustix::io::Errno::NOENT) => return Ok(Found::Missing),
            Err(error) => return Err(refused_open(&path, lock, error)),
        };
        let locked = regular(&file, &path, lock)?;
        let operation = match how {
            Hold::Shared => FlockOperation::NonBlockingLockShared,
            Hold::Exclusive | Hold::ExclusiveNow => FlockOperation::NonBlockingLockExclusive,
        };
        match rustix::fs::flock(&file, operation) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) if how == Hold::ExclusiveNow => {
                return Ok(Found::Busy);
            }
            Err(rustix::io::Errno::WOULDBLOCK) => {
                #[cfg(test)]
                BLOCKED.with(|blocked| {
                    if let Some(blocked) = blocked.borrow_mut().take() {
                        let _ = blocked.send(());
                    }
                });
                waiting();
                tracing::info!(
                    path = %path.display(),
                    "waiting for {}, which another process holds",
                    lock.noun
                );
                let blocking = match how {
                    Hold::Shared => FlockOperation::LockShared,
                    Hold::Exclusive | Hold::ExclusiveNow => FlockOperation::LockExclusive,
                };
                rustix::fs::flock(&file, blocking)
                    .map_err(|error| StoreError::failed(lock.taking, &error))?;
            }
            Err(error) => return Err(StoreError::failed(lock.taking, &error)),
        }
        // The name has to name the inode that this locked. A file put in its place while this
        // waited is another lock, which another process can hold at the same time.
        match rustix::fs::statat(&directory, lock.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) if (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino) => {
                return Ok(Found::Held(file));
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(StoreError::unopenable(&path, &error)),
        }
    }
    Err(StoreError::Unopenable {
        path,
        problem: format!(
            "took another file under its name {TRIES} times while this waited for its lock. \
             Something replaces {}, which {}",
            lock.noun, lock.made_by
        ),
    })
}

/// The `fstat` of `file`, or a refusal where it is not a regular file.
fn regular(file: &OwnedFd, path: &Path, lock: LockFile) -> Result<rustix::fs::Stat, StoreError> {
    use rustix::fs::FileType;
    let stat = rustix::fs::fstat(file).map_err(|error| StoreError::unopenable(path, &error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is not a regular file, and {} needs one", lock.noun),
        });
    }
    Ok(stat)
}

/// The refusal of an open of the lock file.
fn refused_open(path: &Path, lock: LockFile, error: rustix::io::Errno) -> StoreError {
    match error {
        rustix::io::Errno::LOOP => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is a link, and {} follows none", lock.noun),
        },
        // The create of a make opens a directory for writing no more than for reading, and says
        // so this way.
        rustix::io::Errno::ISDIR => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("is not a regular file, and {} needs one", lock.noun),
        },
        error => StoreError::unopenable(path, &error),
    }
}
