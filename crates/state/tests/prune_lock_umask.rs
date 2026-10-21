//! The lock file of the prune under a umask that takes bits away, in a process of its own, because
//! the umask is the process's and the tests of a crate run in threads of one process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use state::prune_lock::{FILE, PruneLock};

/// The server makes the file with mode 0644 under any umask, so a file that root made is one that
/// the user of the server can lock, and the other way round. A file that the user owns gets its
/// mode again. Review found a umask of 077 leaving a file of mode 0600. The file is empty.
#[test]
fn the_lock_file_is_made_with_its_mode_under_any_umask() {
    let dir = tempfile::tempdir().unwrap();
    let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let made = PruneLock::make(dir.path());
    rustix::process::umask(before);
    made.unwrap();
    let path = dir.path().join(FILE);
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
    assert_eq!(metadata.len(), 0);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    PruneLock::make(dir.path()).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
}
