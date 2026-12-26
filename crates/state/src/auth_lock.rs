//! The lock that keeps `tadoru accounts` out of a restore.
//!
//! A restore replaces `state.sqlite`: it removes the write-ahead log and the shared-memory file of
//! the database there, and renames the restored file over it. An account command that runs then
//! writes into a database that is about to go, and says that it worked. One that holds the
//! database open across the rename can leave its write-ahead log beside the restored database,
//! where the next open can replay its pages. So every account command holds this lock shared, for
//! the whole command, reads included, and refuses at once where it is busy. A restore holds it
//! exclusive from its claim on the state root to its end, and waits for an account command that
//! holds it. The running server does not take it: the lock of the state root already keeps a
//! restore away from a running server.
//!
//! A `flock` gives an exclusive hold that waits no turn before a new shared hold. So a command that
//! started while a restore waited for the lock took it beside the commands that held it, changed a
//! database that the restore then replaced, and a steady run of commands could hold the restore off
//! for ever. Found by review. The gate is a second lock that closes that: a restore takes the gate
//! exclusive and then the lock, and holds both, and a command takes the gate shared, then the lock,
//! and lets the gate go. Once a restore holds the gate, no new command starts, and the restore
//! waits only for the commands that already hold the lock.
//!
//! Each is an advisory `flock` on a file in the state root, `auth.gate` and `auth.lock`, with the
//! rules of [`crate::flock`]. Whoever takes them first makes them, with mode 0644 whatever the
//! umask: an account command can run on a state root where no server ever started.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;

use crate::error::StoreError;
use crate::flock::{Found, Hold, LockFile, Place};

/// The name of the lock file, in the state root.
pub const FILE: &str = "auth.lock";

/// The name of the file of the gate, in the state root.
pub const GATE: &str = "auth.gate";

/// The lock file, as the shared `flock` code names it.
const LOCK: LockFile = LockFile {
    name: FILE,
    noun: "the lock of the accounts",
    taking: "taking the lock of the accounts",
    made_by: "an account command and a restore make where it is missing",
};

/// The gate, as the shared `flock` code names it.
const GATE_FILE: LockFile = LockFile {
    name: GATE,
    noun: "the gate of the accounts",
    taking: "taking the gate of the accounts",
    made_by: "an account command and a restore make where it is missing",
};

/// A hold of the lock of the accounts. Dropping it lets the lock go, and then the gate.
#[derive(Debug)]
pub struct AuthLock {
    /// The open file whose `flock` is the hold. Never read: what it holds is the point.
    _file: OwnedFd,
    /// The gate, which a restore holds to its end and an account command lets go once it holds the
    /// lock.
    _gate: Option<OwnedFd>,
}

/// What an account command found when it asked for the lock.
#[derive(Debug)]
pub enum Shared {
    /// The command holds the lock shared, until this drops.
    Held(AuthLock),
    /// A restore holds it, and the command does not wait.
    Busy,
}

impl AuthLock {
    /// Hold the lock shared with no wait, as an account command does, making the files where they
    /// are missing: the gate shared with no wait, then the lock, and the gate goes once the lock is
    /// held. [`Shared::Busy`] where a restore holds either, or waits for the lock. On macOS it then
    /// checks the access control lists of the secrets, before the command opens the state file.
    pub fn share_now(state_root: &Path) -> Result<Shared, StoreError> {
        crate::flock::make(state_root, GATE_FILE)?;
        crate::flock::make(state_root, LOCK)?;
        let gate = match crate::flock::hold(state_root, GATE_FILE, Hold::SharedNow, &mut || {})? {
            Found::Held(gate) => gate,
            Found::Busy => return Ok(Shared::Busy),
            Found::Missing => return Err(missing(state_root, GATE_FILE)),
        };
        let file = match crate::flock::hold(state_root, LOCK, Hold::SharedNow, &mut || {})? {
            Found::Held(file) => file,
            Found::Busy => return Ok(Shared::Busy),
            Found::Missing => return Err(missing(state_root, LOCK)),
        };
        drop(gate);
        // An account command does not take the state root, whose take has this check.
        crate::access_lists::check_at(state_root, None)?;
        Ok(Shared::Held(Self {
            _file: file,
            _gate: None,
        }))
    }

    /// Take the gate exclusive and then the lock, each waiting, as a restore does right after its
    /// claim on the state root, and hold both until this drops. Once the gate is held, no new
    /// account command starts, and this waits only for the commands that hold the lock. It makes
    /// the files where they are missing. `waiting` runs once where another process holds either,
    /// before the first wait, so the caller can say why it waits.
    pub fn take_waiting(state_root: &Path, waiting: impl FnMut()) -> Result<Self, StoreError> {
        let directory = crate::flock::directory(state_root)?;
        Self::take_waiting_in(
            Place {
                directory: directory.as_fd(),
                shown: state_root,
            },
            waiting,
        )
    }

    /// [`Self::take_waiting`] in a state root that is already open, for a caller that pinned its
    /// directory: each file is made and held under that descriptor, so a path above the directory
    /// that moved after the open cannot send one to another root.
    pub(crate) fn take_waiting_in(
        place: Place<'_>,
        mut waiting: impl FnMut(),
    ) -> Result<Self, StoreError> {
        crate::flock::make_in(place, GATE_FILE)?;
        crate::flock::make_in(place, LOCK)?;
        let mut said = false;
        let mut once = || {
            if !std::mem::replace(&mut said, true) {
                waiting();
            }
        };
        let gate = match crate::flock::hold_in(place, GATE_FILE, Hold::Exclusive, &mut once)? {
            Found::Held(gate) => gate,
            Found::Busy | Found::Missing => return Err(missing(place.shown, GATE_FILE)),
        };
        match crate::flock::hold_in(place, LOCK, Hold::Exclusive, &mut once)? {
            Found::Held(file) => Ok(Self {
                _file: file,
                _gate: Some(gate),
            }),
            Found::Busy | Found::Missing => Err(missing(place.shown, LOCK)),
        }
    }
}

/// The refusal where a lock file went between its make and its hold.
fn missing(state_root: &Path, lock: LockFile) -> StoreError {
    StoreError::Unopenable {
        path: state_root.join(lock.name),
        problem: format!(
            "went between its make and its hold. Something removes {}",
            lock.noun
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// Wait until nothing holds the gate or the lock of `dir`, which a test let go.
    fn await_free(dir: &Path) {
        for name in [GATE, FILE] {
            crate::free_lock::await_free(&dir.join(name));
        }
    }

    fn held(shared: Shared) -> AuthLock {
        match shared {
            Shared::Held(held) => held,
            Shared::Busy => panic!("the lock was busy"),
        }
    }

    /// Account commands share the lock. A restore waits for them, and takes it once they are gone.
    /// A command that starts while the restore waits finds the lock busy, as does one while the
    /// restore holds it, and one takes it once the restore lets it go. Without the gate the command
    /// that starts while the restore waits took the lock beside the others.
    #[test]
    fn account_commands_share_the_lock_and_a_restore_holds_them_off() {
        let dir = tempfile::tempdir().unwrap();
        let first = held(AuthLock::share_now(dir.path()).unwrap());
        let second = held(AuthLock::share_now(dir.path()).unwrap());
        // Both let the gate go. A copy of it that stays held stops the restore before it has the gate.
        crate::free_lock::await_free(&dir.path().join(GATE));
        let root = dir.path().to_path_buf();
        let (taken, took) = std::sync::mpsc::channel();
        let (blocked, told) = std::sync::mpsc::channel();
        let restore = std::thread::spawn(move || {
            crate::flock::BLOCKED.with(|hook| *hook.borrow_mut() = Some(blocked));
            let mut waited = false;
            let lock = AuthLock::take_waiting(&root, || waited = true).unwrap();
            taken.send(waited).unwrap();
            lock
        });
        told.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the restore waits for the commands");
        assert!(
            matches!(AuthLock::share_now(dir.path()).unwrap(), Shared::Busy),
            "a new command took the lock while the restore waited"
        );
        drop(first);
        assert!(
            took.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the restore took the lock beside a command"
        );
        drop(second);
        let waited = took
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the restore took the lock");
        assert!(waited, "the restore did not say that it waited");
        let restore = restore.join().unwrap();
        assert!(matches!(
            AuthLock::share_now(dir.path()).unwrap(),
            Shared::Busy
        ));
        drop(restore);
        await_free(dir.path());
        held(AuthLock::share_now(dir.path()).unwrap());
    }

    /// The first taker makes the files, an account command or a restore, on a state root where no
    /// server ever started. A file of this user gets mode 0644 again, whatever made it narrower.
    #[test]
    fn the_first_taker_makes_the_file() {
        for restore in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let made = match restore {
                false => held(AuthLock::share_now(dir.path()).unwrap()),
                true => AuthLock::take_waiting(dir.path(), || {}).unwrap(),
            };
            drop(made);
            for name in [FILE, GATE] {
                let path = dir.path().join(name);
                assert!(path.is_file(), "restore: {restore}, {name}");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            await_free(dir.path());
            drop(held(AuthLock::share_now(dir.path()).unwrap()));
            for name in [FILE, GATE] {
                let mode = std::fs::metadata(dir.path().join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o644, "restore: {restore}, {name}");
            }
            assert_eq!(names(dir.path()), [GATE, FILE], "restore: {restore}");
        }
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A link in place of the lock or of the gate is refused, and so is a directory.
    #[test]
    fn the_lock_file_is_a_regular_file_of_its_own() {
        for name in [FILE, GATE] {
            let dir = tempfile::tempdir().unwrap();
            let elsewhere = dir.path().join("elsewhere");
            std::fs::write(&elsewhere, "").unwrap();
            let root = dir.path().join("state");
            std::fs::create_dir(&root).unwrap();
            std::os::unix::fs::symlink(&elsewhere, root.join(name)).unwrap();
            let refused = AuthLock::share_now(&root).expect_err("a link");
            assert!(
                refused.to_string().contains("is a link"),
                "{name}: {refused}"
            );
            let refused = AuthLock::take_waiting(&root, || {}).expect_err("a link");
            assert!(
                refused.to_string().contains("is a link"),
                "{name}: {refused}"
            );
            std::fs::remove_file(root.join(name)).unwrap();
            std::fs::create_dir(root.join(name)).unwrap();
            let refused = AuthLock::share_now(&root).expect_err("a directory");
            assert!(
                refused.to_string().contains("regular file"),
                "{name}: {refused}"
            );
        }
    }
}
