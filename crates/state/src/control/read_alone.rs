//! The open of the ledger to read alone, with the server stopped: the look at the state file and
//! its side files, the refusal of a file with no part, how long it waits for a lock, and the words
//! of a log that only a writer recovers.

use std::path::Path;

use crate::error::StoreError;

/// Refuse the state file at `path` for a read alone where it is no regular file, a link, or a file
/// that this user cannot read, with what to do: looked at with no link followed and no wait, so a
/// FIFO refuses at once. A file that does not stand is [`StoreError::NoStateFile`].
pub(super) fn readable(path: &Path) -> Result<(), StoreError> {
    use rustix::fs::{FileType, Mode, OFlags};
    let refused = |problem: String| StoreError::Unopenable {
        path: path.to_path_buf(),
        problem,
    };
    let opened = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT => StoreError::NoStateFile {
            path: path.to_path_buf(),
        },
        rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => refused(String::from(
            "cannot be read by this user. It is the server's alone: run the command as the user \
             of the server, or as root",
        )),
        rustix::io::Errno::LOOP => refused(String::from("is a link, not a regular file")),
        error => refused(std::io::Error::from(error).to_string()),
    })?;
    let stat = rustix::fs::fstat(&opened)
        .map_err(|error| refused(std::io::Error::from(error).to_string()))?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Ok(()),
        _ => Err(refused(String::from("is not a regular file"))),
    }
}

/// The refusal of a state file at `path` that holds no part `control`: only a start makes it.
pub(super) fn no_part(path: &Path) -> StoreError {
    StoreError::Refused {
        problem: format!(
            "{} holds no part control, the ledger: only a start of the server makes it, and a \
             start refuses a state file without it. Restore an archive",
            path.display()
        ),
    }
}

/// How long a read of the ledger with the server stopped waits for a lock of SQLite, such as the
/// lock of a `-shm` that another connection builds.
pub(super) const READ_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The error of a read of the ledger alone at `path`. Where SQLite reads the file only after the
/// recovery of a writer, a log whose index it cannot build or lock, or a side file that it cannot
/// make, the refusal says to start the server once.
pub(super) fn read_alone_failed(path: &Path, error: &rusqlite::Error) -> StoreError {
    match needs_a_writer(error) {
        true => StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!(
                "is not read alone: {error}. Its log waits for the recovery that a writer runs, \
                 or a side file of it cannot be made. Start the server once, which recovers it, \
                 then run this again"
            ),
        },
        false => StoreError::unopenable(path, error),
    }
}

/// Whether `error` of a read alone is one that SQLite gives where it reads the file only after the
/// recovery of a writer, a log whose index it cannot build or lock, or a side file that it cannot
/// make: a file that a writer opens, and a read alone does not.
pub(super) fn needs_a_writer(error: &rusqlite::Error) -> bool {
    use rusqlite::ffi;
    error.sqlite_error().is_some_and(|error| {
        matches!(
            error.extended_code,
            ffi::SQLITE_READONLY_ROLLBACK
                | ffi::SQLITE_READONLY_RECOVERY
                | ffi::SQLITE_READONLY_CANTINIT
                | ffi::SQLITE_READONLY_CANTLOCK
        ) || error.code == rusqlite::ErrorCode::CannotOpen
    })
}

/// Refuse a side file of the database at `path`, its `-wal` or its `-shm`, that is no regular file
/// or that has a second name, before SQLite opens the database. A read alone writes the `-shm`,
/// the index of the log, and can make an empty `-wal`, so a second name of either would carry a
/// write of the read to a file outside the state root. Looked at with no link followed. A side file
/// that does not stand passes: SQLite makes it in the state root.
///
/// The state root is the bound of trust here. The look and the open of SQLite are two steps, so a
/// process that changes the state root between them can still put a second name in place, but such
/// a process can already replace the state file itself. The look stops a name that stands before
/// the read, such as one that an operator left.
pub(super) fn sides_plain(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt as _;
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let side = std::path::PathBuf::from(name);
        let refused = |problem: String| StoreError::Unopenable {
            path: side.clone(),
            problem,
        };
        match std::fs::symlink_metadata(&side) {
            Ok(found) if !found.file_type().is_file() => {
                return Err(refused(String::from(
                    "is a link or another kind of file, not a regular file. Move it away, then \
                     run this again",
                )));
            }
            Ok(found) if found.nlink() > 1 => {
                return Err(refused(format!(
                    "has {} names, so a read of the ledger would write a file outside the state \
                     root. Remove the other names of it, then run this again",
                    found.nlink()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(refused(error.to_string())),
        }
    }
    Ok(())
}
