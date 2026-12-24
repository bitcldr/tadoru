//! A wait for the locks of a state root that a test let go, before another take of them with no wait:
//! by the test, or by a command of the binary that it runs. The unit tests of the binary use this file
//! too.

#![allow(clippy::expect_used)]

use std::fs::{File, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

/// Wait until nothing holds a lock file of `state_root`. A file that is missing is free.
///
/// The kernel keeps a `flock` until the last copy of its open file closes. A child process that
/// another test starts has a copy of each open file until it runs its program. So a lock that a test
/// let go can stay held for that moment, and a take with no wait then finds it busy. This takes the
/// lock and lets it go with an unlock, which a copy cannot hold back.
///
/// Call it only where no hold of the lock is alive: it waits for such a hold too, and then panics.
///
/// # Panics
///
/// Where a lock stays held for 30 seconds, or does not lock for another reason.
pub(crate) fn await_free_locks(state_root: &Path) {
    let started = Instant::now();
    for name in [
        state::owner::FILE,
        state::auth_lock::GATE,
        state::auth_lock::FILE,
        state::prune_lock::FILE,
    ] {
        let Ok(file) = File::open(state_root.join(name)) else {
            continue;
        };
        while let Err(error) = file.try_lock() {
            assert!(matches!(error, TryLockError::WouldBlock), "{name}: {error}");
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "{name} stays held"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        file.unlock().expect("the unlock");
    }
}
