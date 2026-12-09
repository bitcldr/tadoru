//! The modes of the names that a publication moves aside: the old state file and its side files
//! keep the accounts, the verifiers and the sessions that the new file replaces, so they go aside
//! with the mode of a database, whatever mode they had.

use std::path::Path;

use super::{PublishError, SIDES, with_suffix};
use crate::open::{DATABASE_MODE, rustix_mode, std_mode};

/// Narrow the state file `file` and each of its side files that stands to the mode of a database,
/// before step 4 moves any of them. Each goes through a descriptor of its own, opened with no link
/// followed, and on Linux with `O_PATH`, which reads no page and whose close lets no lock of this
/// process go. A name that holds no regular file is left as it is: step 4 moves it as it stands.
///
/// # Errors
///
/// [`PublishError::Disk`] where the open of a descriptor or the change of a mode fails.
pub(super) fn narrowed(file: &Path) -> Result<(), PublishError> {
    for side in SIDES.into_iter().chain([""]) {
        narrow(&with_suffix(file, side))?;
    }
    Ok(())
}

/// Narrow `name` where it stands as a regular file with a mode wider than that of a database.
fn narrow(name: &Path) -> Result<(), PublishError> {
    use rustix::fs::{Mode, OFlags};
    let failed = |error: rustix::io::Errno| {
        super::disk(
            "narrowing the mode before the move aside",
            name,
            std::io::Error::from(error),
        )
    };
    #[cfg(target_os = "linux")]
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let handle = match rustix::fs::open(name, flags, Mode::empty()) {
        Ok(handle) => handle,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) => return Ok(()),
        Err(error) => return Err(failed(error)),
    };
    let stat = rustix::fs::fstat(&handle).map_err(failed)?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
        return Ok(());
    }
    let mode = std_mode(stat.st_mode) & 0o777;
    let narrowed = mode & DATABASE_MODE;
    if narrowed == mode {
        return Ok(());
    }
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    super::hooks::narrowing(name)?;
    // The link of the descriptor names its inode, whatever the name holds by now.
    #[cfg(target_os = "linux")]
    let changed = {
        use std::os::fd::AsRawFd as _;
        rustix::fs::chmod(
            format!("/proc/self/fd/{}", handle.as_raw_fd()),
            rustix_mode(narrowed),
        )
    };
    #[cfg(not(target_os = "linux"))]
    let changed = rustix::fs::fchmod(&handle, rustix_mode(narrowed));
    changed.map_err(failed)
}
