//! The modes of the files that a salvage moves aside: the state file of the node and its side
//! files keep the accounts, the verifiers and the sessions that the new file replaced, so they go
//! aside with the mode of a database, whatever mode they had.

use std::path::Path;

use sqlite_base::part;

use super::side_names;
use crate::error::StoreError;
use crate::open::{DATABASE_MODE, rustix_mode, std_mode};

/// Narrow the state file of `state_root` and each of its side files that stands to the mode of a
/// database, before a publication moves them aside. Each goes through a descriptor of its own,
/// opened with no link followed, and on Linux with `O_PATH`, which reads no page and whose close
/// lets no lock of this process go. A name that holds no regular file is left as it is: the
/// publication refuses to move it.
///
/// # Errors
///
/// The errors of the open of a descriptor and of the change of a mode.
pub(super) fn narrowed(state_root: &Path) -> Result<(), StoreError> {
    let file = state_root.join(part::FILE);
    for name in std::iter::once(file.clone()).chain(side_names(&file)) {
        narrow(&file, &name)?;
    }
    Ok(())
}

/// Narrow `name`, the state file `file` or one of its side files, where it stands as a regular file
/// with a mode wider than that of a database.
fn narrow(file: &Path, name: &Path) -> Result<(), StoreError> {
    use rustix::fs::{Mode, OFlags};
    let failed =
        |error: rustix::io::Errno| StoreError::unopenable(file, &std::io::Error::from(error));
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
