//! Which process owns the state root.
//!
//! Two processes writing one state root would each allocate revision numbers and
//! stage generations without seeing the other, whatever the single write path
//! says inside one process. So one of them owns it, and this is how it says so.
//!
//! The lock is a SQLite write transaction, held open for as long as the owner
//! runs. That is a file lock the operating system releases when the process ends,
//! so a crash leaves nothing to detect and nothing to clean up.
//!
//! What was tried first was a Unix domain socket, and review took it apart. A
//! socket has to be looked for and then created, which is two steps and a race
//! between two starts. A live one looks dead once its accept queue fills, because
//! nothing accepts. It needs the state root to be on a filesystem that holds
//! socket nodes, and a path short enough for `sockaddr_un`. None of that is true
//! of a lock SQLite already knows how to take.
//!
//! Its own database, not `control.sqlite`. A transaction held open on that one
//! would block the writes it exists to order.
//!
//! See `docs/03-config-store-and-api/06-config-cli.md`.

use std::path::{Path, PathBuf};

use crate::error::StoreError;

/// The database whose lock is the claim.
pub const FILE: &str = "owner.sqlite";

/// The state root, owned by this process.
///
/// Dropping it gives the state root up. So does ending the process, by any means:
/// the lock lives in the operating system rather than in a file this program has
/// to remember to delete.
#[derive(Debug)]
pub struct Owner {
    path: PathBuf,
    /// The connection holding an open `BEGIN EXCLUSIVE`. Never used for anything
    /// else: what it holds is the point, not what it can read.
    _connection: rusqlite::Connection,
}

impl Owner {
    /// Take the state root, or say that somebody has it.
    ///
    /// One attempt and no waiting. A caller that finds it taken has something to
    /// tell an operator, and waiting would turn that into a command that hangs.
    pub fn take(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        let connection = rusqlite::Connection::open_with_flags(
            crate::open::resolved(&path)?,
            crate::open::flags(),
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
        Self::claim(path, connection)
    }

    /// Take the state root as [`Owner::take`] does, where its lock file exists, and make no file:
    /// for a command line that reads under the lock and writes nothing, as `tadoru zone export`
    /// with the server stopped (`09-authoritative-zones/04-zone-files.md`). Run as root, a lock
    /// file that the open made would be root's, and the user of the server could not take it
    /// again. Review found it. A missing lock file is refused: nothing took this state root yet.
    pub fn take_existing(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        // No `SQLITE_OPEN_CREATE`, so a missing file fails the open, and nothing looks for it
        // first and finds it gone at the open.
        let connection = rusqlite::Connection::open_with_flags(
            crate::open::resolved(&path)?,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|error| match std::fs::symlink_metadata(&path) {
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {
                StoreError::Unopenable {
                    path: path.clone(),
                    problem: String::from(
                        "does not exist, so no server took this state root yet, and this command \
                         makes no file in it. Start the server once",
                    ),
                }
            }
            _ => StoreError::unopenable(&path, &error),
        })?;
        // The rollback journal in memory. The lock file of a start holds no page, so the lock
        // writes the first page in its transaction, and a journal on the disk beside it would be
        // a file of this command while it holds the lock. The test found it. The mode is this
        // connection's alone, and the locks of the file are the same in each mode.
        connection
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        connection
            .query_row("PRAGMA journal_mode = MEMORY", [], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|error| match held_by_somebody(&error) {
                true => StoreError::Owned { path: path.clone() },
                false => StoreError::unopenable(&path, &error),
            })?;
        Self::claim(path, connection)
    }

    /// Hold the write lock of `connection`, the open lock file at `path`.
    fn claim(path: PathBuf, connection: rusqlite::Connection) -> Result<Self, StoreError> {
        // No waiting at all. The default is already zero, and saying it here is
        // what makes "one attempt" a property of this code rather than of a
        // default somebody can change.
        connection
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(|error| StoreError::unopenable(&path, &error))?;

        // `EXCLUSIVE` takes the write lock now rather than at the first write, so
        // a second process finds out immediately. The transaction is never
        // committed: it is released when this connection closes.
        connection
            .execute_batch("BEGIN EXCLUSIVE")
            .map_err(|error| {
                // Contention is the only failure this turns into `Owned`. A malformed
                // database, a read-only file system and a full disk all fail here too,
                // and "stop the other process" is the wrong advice for every one of
                // them. Found by review.
                if held_by_somebody(&error) {
                    StoreError::Owned { path: path.clone() }
                } else {
                    StoreError::unopenable(&path, &error)
                }
            })?;

        Ok(Self {
            path,
            _connection: connection,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Whether this error is another process holding the write lock.
///
/// SQLite reports contention as `SQLITE_BUSY`, and as `SQLITE_LOCKED` when the
/// holder is a connection in this process. Everything else it can report about
/// `BEGIN EXCLUSIVE` is a problem with the file rather than with a competitor.
fn held_by_somebody(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ffi::ErrorCode::DatabaseBusy
                    | rusqlite::ffi::ErrorCode::DatabaseLocked,
                ..
            },
            _
        )
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn one_process_at_a_time_and_the_next_one_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let owned = Owner::take(dir.path()).unwrap();

        let error = Owner::take(dir.path()).expect_err("it is already owned");
        let text = error.to_string();
        assert!(text.contains("is locked by another process"), "{text}");

        drop(owned);
        Owner::take(dir.path()).expect("it was given up");
    }

    /// A failure that is not busy says what it is.
    ///
    /// Telling an operator to stop a server that is not running sends them
    /// looking in the wrong place, so only busy gets that message.
    #[test]
    fn a_failure_that_is_not_busy_is_not_reported_as_a_holder() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the database belongs. Nothing can open that, and it
        // is not another process either.
        std::fs::create_dir(dir.path().join(FILE)).unwrap();

        let error = Owner::take(dir.path()).expect_err("a directory is not a database");
        let text = error.to_string();
        assert!(
            !text.contains("is locked by another process"),
            "a broken file was reported as a holder: {text}"
        );

        // The case above never reaches the lock: opening a directory fails first. A
        // file of the wrong bytes opens and fails at `BEGIN EXCLUSIVE`, which is the
        // path that used to call every failure a holder. Found by review.
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join(FILE), b"this is not a database").unwrap();

        let error = Owner::take(other.path()).expect_err("those bytes are not a database");
        let text = error.to_string();
        assert!(
            !text.contains("is locked by another process"),
            "a malformed database was reported as a holder: {text}"
        );
    }

    /// The names under `dir`, each with its length, so a test sees a file that came or grew.
    fn entries(dir: &Path) -> Vec<(std::ffi::OsString, u64)> {
        let mut out: Vec<(std::ffi::OsString, u64)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), entry.metadata().unwrap().len())
            })
            .collect();
        out.sort();
        out
    }

    /// The lock with no create makes no file: a missing lock file is refused and stays missing,
    /// and one that exists is taken, with no file beside it, and held as the lock of a start is.
    #[test]
    fn the_lock_with_no_create_makes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let refused = Owner::take_existing(dir.path()).expect_err("no lock file");
        assert!(refused.to_string().contains("no server took"), "{refused}");
        assert!(entries(dir.path()).is_empty(), "{:?}", entries(dir.path()));

        drop(Owner::take(dir.path()).unwrap());
        let before = entries(dir.path());
        let held = Owner::take_existing(dir.path()).expect("the lock file exists");
        assert_eq!(entries(dir.path()), before);
        let text = Owner::take(dir.path()).expect_err("it is held").to_string();
        assert!(text.contains("is locked by another process"), "{text}");
        let text = Owner::take_existing(dir.path())
            .expect_err("it is held")
            .to_string();
        assert!(text.contains("is locked by another process"), "{text}");
        drop(held);
        assert_eq!(entries(dir.path()), before);
    }

    /// Two state roots are two claims. A server on one must not stop a server on
    /// the other, which is what a lock outside the state root would do.
    #[test]
    fn two_state_roots_are_owned_separately() {
        let one = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();

        let _first = Owner::take(one.path()).unwrap();
        let _second = Owner::take(other.path()).expect("a different state root");
    }

    /// A process that dies leaves nothing to clean up. Killing one is not
    /// something a test can do to itself, so this is the next thing over:
    /// the database file stays and taking it again works.
    #[test]
    fn what_a_crash_leaves_is_takeable() {
        let dir = tempfile::tempdir().unwrap();
        {
            let _owned = Owner::take(dir.path()).unwrap();
        }
        assert!(
            dir.path().join(FILE).exists(),
            "the database is still there"
        );
        Owner::take(dir.path()).expect("a file nobody holds is not a holder");
    }
}
