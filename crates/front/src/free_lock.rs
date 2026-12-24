//! A wait for a file lock that a test let go and takes again with no wait.

#![allow(clippy::unwrap_used)]

/// Wait until nothing holds the lock file at `path`. A file that is missing is free.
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
/// Where the lock stays held for 30 seconds, or does not lock for another reason.
pub(crate) fn await_free(path: &std::path::Path) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let started = std::time::Instant::now();
    while let Err(error) = file.try_lock() {
        assert!(
            matches!(error, std::fs::TryLockError::WouldBlock),
            "{}: {error}",
            path.display()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{} stays held",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    file.unlock().unwrap();
}
