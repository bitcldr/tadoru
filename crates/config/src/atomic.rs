//! Writing a file so that no reader ever sees half of it.
//!
//! Temporary file, flush, rename, then flush the directory. A reader that
//! arrives in the middle sees the old file or the new one.
//!
//! The directory flush is the step people leave out. Without it the rename can
//! be lost on a power failure while the file's contents survive, which leaves
//! the new data written and nothing pointing at it.
//!
//! `Ok` means one thing here: the file now holds these bytes. The rename is what
//! makes that true, so nothing after the rename can turn the answer into an
//! error. A directory flush that fails warns instead, because an error there
//! would tell the caller the write did not happen while every reader can see
//! that it did.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::error::ConfigError;

/// Write `contents` to `path`, all of it or none of it.
///
/// `mode` is the permission the file ends up with on a Unix system, and is
/// ignored elsewhere.
pub fn write(path: &Path, contents: &str, mode: u32) -> Result<(), ConfigError> {
    write_bytes(path, contents.as_bytes(), mode)
}

/// The same, for content that is not text.
///
/// A generation holds whatever a person put in the config root, and a zone file
/// is not required to be UTF-8 for this crate's purposes. Text is the common
/// case and keeps its own name.
pub fn write_bytes(path: &Path, contents: &[u8], mode: u32) -> Result<(), ConfigError> {
    let parent = path.parent().unwrap_or(Path::new("."));
    // Beside the target, so the rename stays inside one filesystem. A temporary
    // file elsewhere would make the rename a copy, which is not atomic.
    let temporary = parent.join(temporary_name(path));

    // Up to the rename, a failure leaves nothing behind: the caller is being told
    // the write did not happen, and a stray temporary file would contradict that.
    let written = write_temporary(&temporary, contents, mode).and_then(|()| {
        std::fs::rename(&temporary, path).map_err(|e| ConfigError::unwritable(path, &e))
    });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }

    // Past the rename the file is published, so what is left is durability
    // rather than visibility. Found by review: returning an error here said the
    // write did not happen about a file readers could already see.
    sync_directory(parent);
    Ok(())
}

fn write_temporary(path: &Path, contents: &[u8], mode: u32) -> Result<(), ConfigError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = options
        .open(path)
        .map_err(|e| ConfigError::unwritable(path, &e))?;
    file.write_all(contents)
        .map_err(|e| ConfigError::unwritable(path, &e))?;
    // Before the rename, so the rename can only publish bytes that are on the
    // disk. Renaming first would publish a name whose contents are still in the
    // page cache.
    file.sync_all()
        .map_err(|e| ConfigError::unwritable(path, &e))
}

/// Flush the directory entry, so the rename itself is durable.
///
/// Warns and continues. The write has happened, and this decides only whether a
/// power failure in the next moment can lose the name. Some platforms also
/// refuse to open a directory this way, and there the operating system makes the
/// promise instead. Either way the operator gets a line rather than silence,
/// because a lost rename is a file that reappears with its old contents.
pub(crate) fn sync_directory(parent: &Path) {
    if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
        tracing::warn!(
            directory = %parent.display(),
            %error,
            "could not flush the directory; the file is written, and a power failure can still lose its name"
        );
    }
}

/// A name nothing else will pick.
///
/// The process identifier and a counter, because two writers in one process
/// would otherwise collide, and `create_new` would then refuse the second one.
fn temporary_name(path: &Path) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let stem = path
        .file_name()
        .map_or_else(|| "config".into(), |name| name.to_string_lossy());
    format!(
        ".{stem}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn strays(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn a_new_file_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        write(&path, "a = 1\n", 0o640).unwrap();
        assert_eq!(read(&path), "a = 1\n");
        assert!(strays(dir.path()).is_empty(), "a temporary file was left");
    }

    #[test]
    fn an_existing_file_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        write(&path, "old\n", 0o640).unwrap();
        write(&path, "new\n", 0o640).unwrap();
        assert_eq!(read(&path), "new\n");
        assert!(strays(dir.path()).is_empty());
    }

    /// A failure leaves nothing behind, because the caller is being told the
    /// write did not happen.
    #[test]
    fn a_failed_write_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file belongs: the rename cannot replace it.
        let path = dir.path().join("occupied");
        std::fs::create_dir(&path).unwrap();

        write(&path, "anything\n", 0o640).expect_err("a directory is in the way");
        assert!(strays(dir.path()).is_empty(), "a temporary file was left");
    }

    /// Two writers in one process must not collide on the temporary name.
    ///
    /// One target, written by every thread. Separate targets would pass without
    /// the counter, because the target's name is already in the temporary
    /// name: this is the test that fails if the counter goes. Found by review.
    #[test]
    fn two_writers_of_one_file_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let writers = 16;

        std::thread::scope(|scope| {
            for n in 0..writers {
                let path = &path;
                scope.spawn(move || {
                    write(path, &format!("{n}\n"), 0o640).expect("a collision refused a write")
                });
            }
        });

        // Whichever renamed last won, whole. A half-written file would not be
        // one of these, and a collision would have failed a write above.
        let final_text = read(&path);
        let expected: Vec<String> = (0..writers).map(|n| format!("{n}\n")).collect();
        assert!(
            expected.contains(&final_text),
            "torn content: {final_text:?}"
        );
        assert!(strays(dir.path()).is_empty(), "temporary files were left");
    }

    #[cfg(unix)]
    #[test]
    fn the_mode_is_what_was_asked_for() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write(&path, "x\n", 0o600).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the umask or the mode was ignored");
    }
}
