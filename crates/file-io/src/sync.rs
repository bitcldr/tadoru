//! A sync of an open file or directory that reaches the storage.
//!
//! On macOS, `fsync` gives the data to the disk and leaves it in the cache of the disk, where a
//! power cut can lose it. `F_FULLFSYNC` empties that cache too. `File::sync_all` of `std` makes
//! that call, but it needs a `File`. The code that holds an open directory as a descriptor calls
//! [`full`] instead. A change of a name is durable only after the sync of its directory.
//!
//! A file system that does not know the full sync, such as a network share, gives its error, as it
//! does for `File::sync_all`. No weaker sync takes its place, because the caller then reports a
//! change as saved that a power cut can take back.

use std::os::fd::AsFd;

/// Sync the file or the directory `descriptor` to the storage.
///
/// # Errors
///
/// Where the system does not sync it, or its file system knows no full sync.
pub fn full(descriptor: impl AsFd) -> rustix::io::Result<()> {
    #[cfg(target_vendor = "apple")]
    return rustix::io::retry_on_intr(|| rustix::fs::fcntl_fullfsync(&descriptor));
    #[cfg(not(target_vendor = "apple"))]
    rustix::fs::fsync(descriptor)
}

/// Sync the data of the file `descriptor` to the storage, with its length. Linux can leave out the
/// times of the file, and any other system does all of [`full`].
///
/// # Errors
///
/// As [`full`].
pub fn full_data(descriptor: impl AsFd) -> rustix::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return rustix::fs::fdatasync(descriptor);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    full(descriptor)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each call syncs a file, and [`full`] a directory, which is opened to read alone, as each
    /// caller opens one.
    #[test]
    fn a_file_and_a_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "text").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        full(&file).unwrap();
        full_data(&file).unwrap();
        full(std::fs::File::open(dir.path()).unwrap()).unwrap();
    }

    /// The error of the system reaches the caller: a pipe has no storage to sync to. Break: drop
    /// the result of a call.
    #[test]
    fn a_sync_that_fails_is_an_error() {
        let (reader, _writer) = std::io::pipe().unwrap();
        full(&reader).expect_err("a pipe does not sync");
        full_data(&reader).expect_err("a pipe does not sync its data");
    }
}
