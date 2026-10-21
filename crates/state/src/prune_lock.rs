//! The lock that keeps the prune of a journal out of a backup and a restore (ADR-151).
//!
//! The prune raises the header base of a journal in place. A live backup is to copy
//! `control.sqlite` first and the journals after it, and a restore replaces the ledger, the
//! generations and the journals. A prune between two of those copies leaves an archive whose
//! ledger and journals disagree. So a backup holds this lock shared while it copies, a restore
//! holds it exclusive, and the prune tries it exclusive with no wait and skips its tick where it
//! is busy. No configuration command takes it, so a backup still holds up no command (ADR-027).
//! The archive carries no journal today: the backup task of `10-dynamic-updates-later.md` adds
//! them, and until then the hold only orders a backup against the prune.
//!
//! The lock is an advisory `flock` on `prune.lock` in the state root. The kernel lets it go when
//! its process ends, by any means, so a killed backup leaves nothing to clean up. A `flock` holds
//! an inode and not a name, so the file is never replaced while it is in use:
//!
//! - the server makes it at its start, as its own user, with mode 0644 whatever the umask, and
//!   nothing else makes it;
//! - each open follows no link, and refuses a file that is not a regular one;
//! - a hold that waited checks that the name still names the inode it locked;
//! - no backup writes its archive into the state root, and no archive puts the file back.
//!
//! The file is empty, and it is opened read only, which a `flock` needs and nothing more. So the
//! user of the server and root can both lock it, whoever made it.

use std::os::fd::OwnedFd;
use std::path::Path;

use crate::error::StoreError;

/// The name of the lock file, in the state root.
pub const FILE: &str = "prune.lock";

/// The mode of the lock file: readable by all, because a `flock` needs a file that is open, and
/// nothing more.
const MODE: u32 = 0o644;

/// How many times a hold opens the file again where another file took its name while it waited.
const TRIES: usize = 3;

/// A hold of the lock of the prune, shared or exclusive. Dropping it lets the lock go.
#[derive(Debug)]
pub struct PruneLock {
    /// The open file whose `flock` is the hold. Never read: what it holds is the point.
    _file: OwnedFd,
}

#[cfg(test)]
thread_local! {
    /// Told once, where a test set it, when a hold of this thread finds the lock busy and is about
    /// to wait for it.
    static BLOCKED: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// How a hold takes the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    Shared,
    Exclusive,
    ExclusiveNow,
}

impl PruneLock {
    /// Make the lock file where it is missing, with mode 0644 whatever the umask, as the server
    /// does at its start, as its own user. A file that this user owns gets mode 0644 again. A link
    /// in its place, and a file that is not a regular one, are refused.
    pub fn make(state_root: &Path) -> Result<(), StoreError> {
        use rustix::fs::OFlags;
        let path = state_root.join(FILE);
        let directory = directory(state_root)?;
        let file = rustix::fs::openat(
            &directory,
            FILE,
            OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            crate::open::rustix_mode(MODE),
        )
        .map_err(|error| refused_open(&path, error))?;
        let stat = regular(&file, &path)?;
        if stat.st_uid == rustix::process::geteuid().as_raw() {
            rustix::fs::fchmod(&file, crate::open::rustix_mode(MODE))
                .map_err(|error| StoreError::unopenable(&path, &error))?;
        }
        Ok(())
    }

    /// Hold the lock shared, as a backup does while it copies. It waits for a prune or a restore
    /// that holds it, and several backups share it. `None` where the server never made the file,
    /// which a backup with the lock of the state root does without, because no prune runs then.
    pub fn share(state_root: &Path) -> Result<Option<Self>, StoreError> {
        hold(state_root, Hold::Shared, &mut || {})
    }

    /// Take the lock exclusive with no wait, as the prune does. `None` where a backup or a restore
    /// holds it, and the prune then skips its tick. A file that is missing is refused: the server
    /// made it at its start.
    pub fn try_take(state_root: &Path) -> Result<Option<Self>, StoreError> {
        match hold(state_root, Hold::ExclusiveNow, &mut || {}) {
            Ok(Some(held)) => Ok(Some(held)),
            Ok(None) => Err(missing(state_root)),
            Err(StoreError::Owned { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Take the lock exclusive, waiting for every hold before it, as a restore does after the lock
    /// of the state root. `waiting` runs once where another process holds the lock, before the
    /// wait, so the caller can say why it waits. `None` where the server never made the file, so
    /// no backup holds it.
    pub fn take_waiting(
        state_root: &Path,
        mut waiting: impl FnMut(),
    ) -> Result<Option<Self>, StoreError> {
        hold(state_root, Hold::Exclusive, &mut waiting)
    }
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

/// Take the lock as `how` says. `None` where the file is missing, and [`StoreError::Owned`] where
/// a hold with no wait finds it busy. A hold that waits runs `waiting` first. A hold that finds
/// another file under the name after its `flock` opens the file again, up to [`TRIES`] times.
fn hold(
    state_root: &Path,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Option<PruneLock>, StoreError> {
    use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
    let path = state_root.join(FILE);
    let directory = directory(state_root)?;
    for _ in 0..TRIES {
        let file = match rustix::fs::openat(
            &directory,
            FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => file,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(refused_open(&path, error)),
        };
        let locked = regular(&file, &path)?;
        let operation = match how {
            Hold::Shared => FlockOperation::NonBlockingLockShared,
            Hold::Exclusive | Hold::ExclusiveNow => FlockOperation::NonBlockingLockExclusive,
        };
        match rustix::fs::flock(&file, operation) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) if how == Hold::ExclusiveNow => {
                return Err(StoreError::Owned { path });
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
                    "waiting for the lock of the prune of a journal, which another process holds"
                );
                let blocking = match how {
                    Hold::Shared => FlockOperation::LockShared,
                    _ => FlockOperation::LockExclusive,
                };
                rustix::fs::flock(&file, blocking)
                    .map_err(|error| StoreError::failed("taking the lock of the prune", &error))?;
            }
            Err(error) => return Err(StoreError::failed("taking the lock of the prune", &error)),
        }
        // The name has to name the inode that this locked. A file put in its place while this
        // waited is another lock, which a prune or a restore can hold at the same time.
        match rustix::fs::statat(&directory, FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) if (named.st_dev, named.st_ino) == (locked.st_dev, locked.st_ino) => {
                return Ok(Some(PruneLock { _file: file }));
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => continue,
            Err(error) => return Err(StoreError::unopenable(&path, &error)),
        }
    }
    Err(StoreError::Unopenable {
        path,
        problem: format!(
            "took another file under its name {TRIES} times while this waited for its lock. \
             Something replaces the lock of the prune, which only the server makes"
        ),
    })
}

/// The `fstat` of `file`, or a refusal where it is not a regular file.
fn regular(file: &OwnedFd, path: &Path) -> Result<rustix::fs::Stat, StoreError> {
    use rustix::fs::FileType;
    let stat = rustix::fs::fstat(file).map_err(|error| StoreError::unopenable(path, &error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: String::from("is not a regular file, and the lock of the prune needs one"),
        });
    }
    Ok(stat)
}

/// The refusal of an open of the lock file.
fn refused_open(path: &Path, error: rustix::io::Errno) -> StoreError {
    match error {
        rustix::io::Errno::LOOP => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: String::from("is a link, and the lock of the prune follows none"),
        },
        error => StoreError::unopenable(path, &error),
    }
}

/// The refusal where the lock file is missing beside a running server.
pub(crate) fn missing(state_root: &Path) -> StoreError {
    StoreError::Unopenable {
        path: state_root.join(FILE),
        problem: String::from(
            "is missing. The server makes it at its start, and nothing else does, so start the \
             server again, which makes it",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A state root whose lock file the server made.
    fn made() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        PruneLock::make(dir.path()).unwrap();
        dir
    }

    /// Shared holds share. An exclusive one finds them and gets `None`, and takes the lock once
    /// they are gone. While it holds the lock, another exclusive try gets `None` too.
    #[test]
    fn a_backup_holds_the_prune_off_and_the_prune_holds_a_backup_off() {
        let dir = made();
        let first = PruneLock::share(dir.path()).unwrap().expect("made");
        let second = PruneLock::share(dir.path()).unwrap().expect("made");
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(first);
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(second);
        let prune = PruneLock::try_take(dir.path()).unwrap().expect("free");
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(prune);
        let restore = PruneLock::take_waiting(dir.path(), || {})
            .unwrap()
            .expect("made");
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(restore);
        assert!(PruneLock::try_take(dir.path()).unwrap().is_some());
    }

    /// A shared hold waits for the restore that holds the lock exclusive, and gets it once the
    /// restore lets it go.
    #[test]
    fn a_backup_waits_for_a_restore() {
        let dir = made();
        let restore = PruneLock::take_waiting(dir.path(), || {})
            .unwrap()
            .expect("made");
        let root = dir.path().to_path_buf();
        let (sender, receiver) = std::sync::mpsc::channel();
        let backup = std::thread::spawn(move || {
            let held = PruneLock::share(&root).unwrap();
            sender.send(held.is_some()).unwrap();
            drop(held);
        });
        assert!(
            receiver
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the backup did not wait"
        );
        drop(restore);
        let held = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the backup took the lock");
        assert!(held);
        backup.join().unwrap();
    }

    /// Only the server makes the file. A backup and a restore get `None` where it is missing, and
    /// the prune a refusal that says to start the server.
    #[test]
    fn a_missing_file_is_made_by_the_server_alone() {
        let dir = tempfile::tempdir().unwrap();
        assert!(PruneLock::share(dir.path()).unwrap().is_none());
        assert!(
            PruneLock::take_waiting(dir.path(), || {})
                .unwrap()
                .is_none()
        );
        let refused = PruneLock::try_take(dir.path()).expect_err("missing");
        assert!(refused.to_string().contains("is missing"), "{refused}");
        assert!(!dir.path().join(FILE).exists());
    }

    /// A link in place of the file is refused, and so are a directory and a pipe, which the open
    /// does not wait on.
    #[test]
    fn the_lock_file_is_a_regular_file_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        let root = dir.path().join("state");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join(FILE)).unwrap();
        let refused = PruneLock::make(&root).expect_err("a link");
        assert!(refused.to_string().contains("is a link"), "{refused}");
        let refused = PruneLock::share(&root).expect_err("a link");
        assert!(refused.to_string().contains("is a link"), "{refused}");
        std::fs::remove_file(root.join(FILE)).unwrap();

        std::fs::create_dir(root.join(FILE)).unwrap();
        let refused = PruneLock::try_take(&root).expect_err("a directory");
        assert!(refused.to_string().contains("regular file"), "{refused}");
        std::fs::remove_dir(root.join(FILE)).unwrap();

        // rustix has no `mknodat` on macOS, so the tool makes the pipe.
        let made = std::process::Command::new("mkfifo")
            .arg(root.join(FILE))
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "mkfifo: {made}");
        let refused = PruneLock::share(&root).expect_err("a pipe");
        assert!(refused.to_string().contains("regular file"), "{refused}");
    }

    /// A hold that waited, and finds another file under the name once it has the lock, opens the
    /// file under the name again, so it never holds a lock that a prune does not see.
    #[test]
    fn a_hold_that_waited_locks_the_file_that_the_name_names() {
        let dir = made();
        let first = PruneLock::take_waiting(dir.path(), || {})
            .unwrap()
            .expect("made");
        let root = dir.path().to_path_buf();
        let (blocked, told) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            BLOCKED.with(|hook| *hook.borrow_mut() = Some(blocked));
            PruneLock::share(&root).unwrap().expect("made")
        });
        // The backup opened the old file and found it locked.
        told.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the backup waits on the old file");
        // The name takes a new file while the backup waits on the old one.
        std::fs::remove_file(dir.path().join(FILE)).unwrap();
        PruneLock::make(dir.path()).unwrap();
        drop(first);
        let shared = waiting.join().unwrap();
        assert!(
            PruneLock::try_take(dir.path()).unwrap().is_none(),
            "the backup holds the file that the name names"
        );
        drop(shared);
    }
}
