//! The lock that keeps the prune of a journal out of a backup and a restore.
//!
//! The prune raises the header base of a journal in place. A live backup is to copy
//! the ledger first and the journals after it, and a restore replaces the ledger, the
//! generations and the journals. A prune between two of those copies leaves an archive whose ledger
//! and journals disagree. So a backup holds this lock shared while it copies, a restore holds it
//! exclusive, and the prune tries it exclusive with no wait and skips its tick where it is busy. The
//! archive carries no journal today, so for the prune the hold only orders a backup against it. A
//! start of the server that moves a damaged query log aside takes it exclusive with no wait too, so
//! no backup copies the query log while it moves.
//!
//! Every writer of the secret `tls_pkcs12_password` and of its stage holds it exclusive too, so no
//! backup copies the password in the middle of a change: a change of the PKCS #12 file and its
//! password, which submits its configuration command under it, a write or a clear of the password
//! alone, a settle of a stage that acts, and `tadoru secret set` and `clear` with the server
//! stopped. None of them waits for input under it, and each holds it for a short, bounded time, so
//! a backup that meets one waits that long inside its own bound. The file stays at its path while
//! the server runs: a writer in the server refuses where it is missing, and a restart of the server
//! makes it again.
//!
//! The lock is an advisory `flock` on `prune.lock` in the state root, with the rules of
//! [`crate::flock`]. The kernel lets it go when its process ends, by any means, so a killed backup
//! leaves nothing to clean up. The server makes it at its start, as its own user, with mode 0644
//! whatever the umask, and nothing else makes it.

use std::os::fd::OwnedFd;
use std::path::Path;

use crate::error::StoreError;
use crate::flock::{Found, Hold};

/// The name of the lock file, in the state root.
pub const FILE: &str = "prune.lock";

/// The lock file, as the shared `flock` code names it.
const LOCK: crate::flock::LockFile = crate::flock::LockFile {
    name: FILE,
    noun: "the lock of the prune",
    taking: "taking the lock of the prune",
    made_by: "only the server makes",
};

/// A hold of the lock of the prune, shared or exclusive. Dropping it lets the lock go.
#[derive(Debug)]
pub struct PruneLock {
    /// The open file whose `flock` is the hold. Never read: what it holds is the point.
    _file: OwnedFd,
    /// The device and the inode of the directory whose lock file this holds, read from the
    /// descriptor through which the lock was taken.
    root: (u64, u64),
}

impl PruneLock {
    /// Make the lock file where it is missing, with mode 0644 whatever the umask, as the server
    /// does at its start, as its own user. A file that this user owns gets mode 0644 again. A link
    /// in its place, and a file that is not a regular one, are refused.
    pub fn make(state_root: &Path) -> Result<(), StoreError> {
        crate::flock::make(state_root, LOCK)
    }

    /// Hold the lock shared, as a backup does while it copies. It waits for a prune or a restore
    /// that holds it, and several backups share it. `None` where the server never made the file,
    /// which a backup with the lock of the state root does without, because no prune runs then.
    pub fn share(state_root: &Path) -> Result<Option<Self>, StoreError> {
        hold(state_root, Hold::Shared, &mut || {})
    }

    /// [`PruneLock::share`] for a backup beside a running server, before its first look at the state
    /// root, with a bound on the wait. It tries the lock with no wait, again and again, and `waiting`
    /// runs once, at the first try that finds the lock held, so the caller can say why it waits. A
    /// lock file that a try finds replaced is opened again, and `waiting` does not run again. The
    /// hold knows its directory, so [`PruneLock::holds_in`] tells where the path of the state root
    /// names another one.
    ///
    /// # Errors
    ///
    /// [`StoreError::Owned`] where the lock is still held at the end of the bound
    /// ([`WAIT_BOUND`]), and the errors of the open of the directory and of the lock file.
    pub fn share_waiting(
        state_root: &Path,
        waiting: impl FnMut(),
    ) -> Result<Option<Self>, StoreError> {
        let directory = crate::flock::directory(state_root)?;
        bounded(
            (std::os::fd::AsFd::as_fd(&directory), state_root),
            (
                Hold::SharedNow,
                "an exclusive hold, of a restore, a start or a prune of a journal or of the \
                 generations",
            ),
            waiting,
        )
    }

    /// [`PruneLock::take_waiting`] in the state root that `directory` holds open, shown as
    /// `shown`: the lock of that directory, whatever names the path of the state root now, as a
    /// restore takes it in the state root that it pinned. It waits with the bound of
    /// [`PruneLock::share_waiting`], and `waiting` runs once.
    ///
    /// # Errors
    ///
    /// As [`PruneLock::share_waiting`].
    pub fn take_waiting_in(
        directory: std::os::fd::BorrowedFd<'_>,
        shown: &Path,
        waiting: impl FnMut(),
    ) -> Result<Option<Self>, StoreError> {
        bounded(
            (directory, shown),
            (Hold::ExclusiveNow, "a backup"),
            waiting,
        )
    }

    /// Whether the path `state_root` still names the directory whose lock file this holds. A state
    /// root renamed while its taker waited, with another put at its path, holds off nothing that
    /// reads by the path.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unopenable`] where the path names another directory or nothing.
    pub fn holds_in(&self, state_root: &Path) -> Result<(), StoreError> {
        let now = rustix::fs::statat(
            rustix::fs::CWD,
            state_root,
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .ok()
        .map(|stat| sqlite_base::open::identity_of(&stat));
        match now == Some(self.root) {
            true => Ok(()),
            false => Err(StoreError::Unopenable {
                path: state_root.to_path_buf(),
                problem: format!(
                    "is no longer the directory whose {FILE} this holds: it was moved, and another \
                     put at its path. Nothing was written. Put the state root back at its path, and \
                     run this again"
                ),
            }),
        }
    }

    /// Refuse the state root at `state_root`, whose lock file this holds, where an access control
    /// list opens a secret of it or a volume ignores owners, with the words of a start. A backup
    /// beside a running server asks here, before it opens a store or copies a secret, because it
    /// does not take the state root, and the server can be of a build that never looked. Off macOS
    /// it does nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unopenable`], also where the path names another directory now.
    pub fn check_lists(&self, state_root: &Path) -> Result<(), StoreError> {
        crate::access_lists::check_at(state_root, Some(self.root))
    }

    /// The device and the inode of the state root whose lock file this holds.
    pub(crate) fn root(&self) -> (u64, u64) {
        self.root
    }

    /// [`PruneLock::try_take`] that tells a missing lock file from every other refusal, for a prune
    /// that goes on with no lock only where no start made the file, so no backup can hold it.
    ///
    /// # Errors
    ///
    /// The errors of the open of the directory and of the lock file but a missing one.
    pub fn try_take_if_made(state_root: &Path) -> Result<Taken, StoreError> {
        let (found, root) = found(state_root, Hold::ExclusiveNow, &mut || {})?;
        match found {
            Found::Held(file) => Ok(Taken::Held(Self { _file: file, root })),
            Found::Busy => Ok(Taken::Busy),
            Found::Missing => Ok(Taken::Missing),
        }
    }

    /// Take the lock exclusive with no wait, as the prune does. `None` where a backup or a restore
    /// holds it, and the prune then skips its tick. A file that is missing is refused: the server
    /// made it at its start.
    pub fn try_take(state_root: &Path) -> Result<Option<Self>, StoreError> {
        let (found, root) = found(state_root, Hold::ExclusiveNow, &mut || {})?;
        match found {
            Found::Held(file) => Ok(Some(Self { _file: file, root })),
            Found::Busy => Ok(None),
            Found::Missing => Err(missing(state_root)),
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

/// Take the lock as `how` says, waiting: `None` where the file is missing.
fn hold(
    state_root: &Path,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<Option<PruneLock>, StoreError> {
    let (found, root) = found(state_root, how, waiting)?;
    match found {
        Found::Held(file) => Ok(Some(PruneLock { _file: file, root })),
        Found::Missing => Ok(None),
        // A hold that waits is never busy.
        Found::Busy => Err(StoreError::Owned {
            path: state_root.join(FILE),
        }),
    }
}

/// One take of the lock as `how` says, with the device and the inode of the directory that it opened
/// for the lock file.
fn found(
    state_root: &Path,
    how: Hold,
    waiting: &mut dyn FnMut(),
) -> Result<(Found, (u64, u64)), StoreError> {
    let directory = crate::flock::directory(state_root)?;
    let directory = std::os::fd::AsFd::as_fd(&directory);
    let root = identity(directory, state_root)?;
    let place = crate::flock::Place {
        directory,
        shown: state_root,
    };
    Ok((crate::flock::hold_in(place, LOCK, how, waiting)?, root))
}

/// The device and the inode of the open directory `directory`, shown as `shown`.
fn identity(
    directory: std::os::fd::BorrowedFd<'_>,
    shown: &Path,
) -> Result<(u64, u64), StoreError> {
    rustix::fs::fstat(directory)
        .map(|stat| sqlite_base::open::identity_of(&stat))
        .map_err(|error| StoreError::unopenable(shown, &std::io::Error::from(error)))
}

/// What [`PruneLock::try_take_if_made`] found.
#[derive(Debug)]
pub enum Taken {
    /// The lock, now held.
    Held(PruneLock),
    /// Another holds it: a backup, a restore, a start or the prune of a journal.
    Busy,
    /// No start made the lock file, so nothing holds it.
    Missing,
}

/// How long a backup beside a running server and a restore wait for the lock of the prune: a
/// restore or a start that holds it past this has stopped where it should not, and a person reads
/// the refusal rather than a command that never ends.
pub const WAIT_BOUND: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// How long a bounded wait sleeps between two tries.
const WAIT_STEP: std::time::Duration = std::time::Duration::from_millis(50);

/// The bound of a wait on this thread: [`WAIT_BOUND`], or the one that a test set.
fn wait_bound() -> std::time::Duration {
    hooks::wait_bound().unwrap_or(WAIT_BOUND)
}

/// The bounded wait of [`PruneLock::share_waiting`] and [`PruneLock::take_waiting_in`]: tries of
/// `how`, a hold with no wait, in the directory `directory` shown as `shown`, until one takes the
/// lock or the bound passes. The clock is read before each try, and the sleep between two tries
/// never runs past the bound, so no try takes the lock after it. `holder` names who can hold the
/// lock against this taker, for the words of the refusal.
fn bounded(
    (directory, shown): (std::os::fd::BorrowedFd<'_>, &Path),
    (how, holder): (Hold, &str),
    mut waiting: impl FnMut(),
) -> Result<Option<PruneLock>, StoreError> {
    let root = identity(directory, shown)?;
    let bound = wait_bound();
    let started = std::time::Instant::now();
    let mut said = false;
    loop {
        let Some(_) = bound
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
        else {
            return Err(StoreError::Unopenable {
                path: shown.join(FILE),
                problem: format!(
                    "is still held after {} seconds, by {holder}. Nothing was written. Run this \
                     again once it ends",
                    bound.as_secs()
                ),
            });
        };
        let place = crate::flock::Place { directory, shown };
        match crate::flock::hold_in(place, LOCK, how, &mut || {})? {
            Found::Held(file) => {
                return Ok(Some(PruneLock { _file: file, root }));
            }
            Found::Missing => return Ok(None),
            Found::Busy => {}
        }
        if !std::mem::replace(&mut said, true) {
            waiting();
        }
        // What is left now, after the try and the line of the wait.
        std::thread::sleep(WAIT_STEP.min(bound.saturating_sub(started.elapsed())));
    }
}

/// The bound of the waits of this thread for the tests. Only a build with debug assertions and the
/// tests or the feature `test-support` has it.
#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
pub mod hooks {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        static BOUND: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    /// Bound the waits of this thread by `bound`, or by [`super::WAIT_BOUND`] with `None`.
    pub fn set_wait_bound(bound: Option<Duration>) {
        BOUND.with(|set| set.set(bound));
    }

    /// The bound that a test set on this thread.
    pub(super) fn wait_bound() -> Option<Duration> {
        BOUND.with(Cell::get)
    }
}

/// The fallback of [`hooks`] in a build without it: no test bound.
#[cfg(not(all(debug_assertions, any(test, feature = "test-support"))))]
mod hooks {
    #[inline(always)]
    pub(super) fn wait_bound() -> Option<std::time::Duration> {
        None
    }
}

/// The refusal where the lock file is missing beside a running server.
pub fn missing(state_root: &Path) -> StoreError {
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

    /// A bounded wait reads the clock before each try, so a wait whose bound is spent takes no
    /// lock, even a free one. Only a build with debug assertions has the test bound. Break: the try
    /// before the look at the clock.
    #[cfg(debug_assertions)]
    #[test]
    fn a_spent_bound_takes_no_lock() {
        let dir = made();
        hooks::set_wait_bound(Some(std::time::Duration::ZERO));
        let refused = PruneLock::share_waiting(dir.path(), || {}).expect_err("spent");
        hooks::set_wait_bound(None);
        assert!(
            refused.to_string().contains("is still held after"),
            "{refused}"
        );
        PruneLock::share_waiting(dir.path(), || {})
            .unwrap()
            .expect("made");
    }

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
        crate::free_lock::await_free(&dir.path().join(FILE));
        let prune = PruneLock::try_take(dir.path()).unwrap().expect("free");
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(prune);
        let restore = PruneLock::take_waiting(dir.path(), || {})
            .unwrap()
            .expect("made");
        assert!(PruneLock::try_take(dir.path()).unwrap().is_none());
        drop(restore);
        crate::free_lock::await_free(&dir.path().join(FILE));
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
            crate::flock::BLOCKED.with(|hook| *hook.borrow_mut() = Some(blocked));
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
