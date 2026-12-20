//! Writing a file so that no reader ever sees half of it, as an error of the configuration.
//!
//! The write itself is `file_io::atomic`, which gives a `FileError`. The writers of this crate
//! return a `ConfigError`, so these give the same file and problem as one, with no setting, no line
//! and no rule, and the map stays in one place. A crate outside this one names `file_io::atomic`.

use std::path::Path;

use settings::error::ConfigError;

/// Write `contents` to `path`, all of it or none of it, as [`file_io::atomic::write`] does.
///
/// `mode` is the permission the file ends up with on a Unix system, and is
/// ignored elsewhere.
pub fn write(path: &Path, contents: &str, mode: u32) -> Result<(), ConfigError> {
    file_io::atomic::write(path, contents, mode).map_err(ConfigError::of_file)
}

/// The same, for content that is not text, as [`file_io::atomic::write_bytes`] does. Only the walk
/// of a platform without the open of a directory of Unix writes through it, and the tests here.
#[cfg(any(test, not(unix)))]
pub fn write_bytes(path: &Path, contents: &[u8], mode: u32) -> Result<(), ConfigError> {
    file_io::atomic::write_bytes(path, contents, mode).map_err(ConfigError::of_file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A write that fails gives the error that `ConfigError::unwritable` made before the write
    /// moved: the file and the text of the system, with no setting, no line and no rule. Breaks:
    /// a setting added on the way; the problem dropped.
    #[test]
    fn a_failed_write_is_an_unwritable_configuration_file() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file belongs: the rename cannot replace it.
        let path = dir.path().join("occupied");
        std::fs::create_dir(&path).unwrap();
        for error in [
            write(&path, "anything\n", 0o640).expect_err("a directory is in the way"),
            write_bytes(&path, b"anything\n", 0o640).expect_err("a directory is in the way"),
        ] {
            assert_eq!(error.file, path);
            assert_eq!((error.setting, error.line, error.rule), (None, None, None));
            assert!(!error.problem.is_empty());
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
