//! What the tests of another crate need of the state file. Only the feature `test-support` builds
//! it, and the tests of this crate. The make of the file and the opens of a store are in each such
//! build. What breaks a table, holds the lock of the file, hooks a write or drops the serial
//! witness is only in a build with debug assertions too, so a release build of the tests has none
//! of it. The ledger at given steps, which gives a connection of an administrator, serves the tests
//! of this crate alone.
//!
//! Only a start and a restore make the state file, so a test that opens a part makes the file first
//! as a start does.

use std::path::Path;

use sqlite_base::part;

use super::StateFileError;
use crate::auth::AuthStore;
pub use crate::auth::older::older_accounts_file;
use crate::error::StoreError;
use crate::witness::SerialWitness;

/// Make the state file of `state_root`, as the open of a start makes it, and close it: the fixture
/// of a state root that a server started on. Where the directory does not stand, it is made first,
/// mode 0700, as a start makes its roots.
///
/// # Errors
///
/// The errors of the make of the directory and of [`super::open_at_start`].
pub fn state_file(state_root: &Path) -> Result<(), StateFileError> {
    use std::os::unix::fs::DirBuilderExt;
    if !state_root.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_root)
            .map_err(|error| StoreError::failed("making the state root", &error))?;
    }
    super::open_at_start(state_root, &mut |_| {}).map(drop)
}

/// [`state_file`] where no state file stands, and nothing where one does, in a build of the tests
/// with no debug assertions, where [`state_file_where_none`] is not built. It hands out no
/// connection, and the new file keeps its part `serials`, as a start made it. Gives whether it
/// made the file.
///
/// # Errors
///
/// The errors of [`state_file`], each as a [`StoreError`].
pub fn state_file_made(state_root: &Path) -> Result<bool, StoreError> {
    if super::stands(&state_root.join(part::FILE))? {
        return Ok(false);
    }
    state_file(state_root).map_err(|error| match error {
        StateFileError::Store(error) => error,
        other => StoreError::refused(&other),
    })?;
    Ok(true)
}

/// The part `auth` of the state file of `state_root`, as a server opens it: the file is made as a
/// start makes it, where it does not stand, and every write goes through the write queue of the
/// process.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn auth_store(state_root: &Path) -> Result<AuthStore, StateFileError> {
    let mut opened = super::open_at_start(state_root, &mut |_| {})?;
    Ok(opened.auth()?)
}

/// The part `auth` of the state file of `state_root`, as a command of a person opens it: the file
/// is made as a start makes it, where it does not stand, and each write waits on the lock of the
/// file as `tadoru accounts` waits.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn command_store(state_root: &Path) -> Result<AuthStore, StateFileError> {
    if !super::stands(&state_root.join(part::FILE))? {
        hooks::state_file_in(state_root)?;
    }
    Ok(AuthStore::open(state_root)?)
}

/// The part `control` of the state file of `state_root`, the ledger, as a process with the server
/// stopped opens it: the file is made as a start makes it, where it does not stand. The fixture of
/// a test that opens a ledger on a new root.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of the ledger.
pub fn control(state_root: &Path) -> Result<crate::ControlStore, StateFileError> {
    if !super::stands(&state_root.join(part::FILE))? {
        hooks::state_file_in(state_root)?;
    }
    Ok(crate::ControlStore::open(state_root)?)
}

/// The reserved end of a part `query_log`, and the job, the request and who asked of each of its
/// records, in the order of their ids.
pub type QueryLogRows = (Option<i64>, Vec<(i64, i64, String)>);

/// Make the file of the ledger of an older build in `state_root`, a build before the ledger moved
/// into the state file, with every step of the ledger and no row: the file that a start leaves as
/// it is.
///
/// # Errors
///
/// The errors of the open.
pub fn older_ledger_file(state_root: &Path) -> Result<(), StoreError> {
    let path = state_root.join(crate::older_build::CONTROL);
    drop(crate::open::open(
        &path,
        crate::open::Durability::Flush,
        crate::control::MIGRATIONS,
    )?);
    Ok(())
}

/// The part `serials` of the state file of `state_root`, as the server opens it after the step of
/// the state file: the file is made as a start makes it, where it does not stand, and the part with
/// it, as a first start makes it, with a new lineage. Every write goes through the write queue of
/// the process.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn witness(state_root: &Path) -> Result<SerialWitness, StateFileError> {
    if !super::stands(&state_root.join(part::FILE))? {
        hooks::state_file_in(state_root)?;
    }
    Ok(SerialWitness::open(state_root)?)
}

/// The copy of the witness of `state_root` that a backup puts in an archive, opened as a restore
/// opens it: the part alone is copied as the second snapshot of a backup copies it, into a folder
/// under `directory`, and that copy into a state file of its own in another folder there.
///
/// # Errors
///
/// [`StoreError::Refused`] where the backup would carry no copy, and the errors of the snapshot
/// and of [`SerialWitness::open_copy`].
pub fn witness_copy(state_root: &Path, directory: &Path) -> Result<SerialWitness, StoreError> {
    let archived = directory.join("archived");
    let file = match super::witness_snapshot(state_root, &archived)? {
        super::WitnessSnapshot::Copied(file) => file,
        other => {
            return Err(StoreError::refused(&format!(
                "the backup carries no copy of the witness: {other:?}"
            )));
        }
    };
    let opened = directory.join("opened");
    std::fs::create_dir_all(&opened)
        .map_err(|error| StoreError::failed("making a place for the copy", &error))?;
    SerialWitness::open_copy(&file, &opened)
}

/// The plan of the dry run of a restore over the state root of `pinned`, with `accounts` saying
/// whether the archive carries its accounts and `witness` the decision for the serial witness,
/// whatever the copy holds: [`super::restore_preview`] with a staging directory of its own, which
/// goes before it returns.
///
/// # Errors
///
/// The errors of [`super::restore_preview`], and of the make of the staging directory.
pub fn restore_plan(
    pinned: &crate::backup::PinnedRoot,
    accounts: bool,
    witness: super::RestoreWitness,
) -> Result<super::Planned, StateFileError> {
    let staging = tempfile::tempdir()
        .map_err(|error| StoreError::failed("making a staging directory for a test", &error))?;
    super::restore_preview(pinned, accounts, staging.path(), false, &|_| witness)
        .map(|(planned, _)| planned)
}

/// Put a new state file in `state_root` as a restore puts its build in place: the accounts of the
/// database at `accounts`, or those of the node where `None`, the serial witness by `witness`, no
/// time of records, and a ledger. Gives what the build made.
///
/// The ledger is a new one made by its steps where `fresh`. Else it is the ledger of the node,
/// copied whole, or a new one where the node has no state file or its file holds no part
/// `control`. A restore also moves the era of the ledger and merges the copy of the serial witness
/// of the archive into the build (`config::WitnessRestore::merge_built`) before it publishes it.
/// This runs neither.
///
/// # Errors
///
/// [`StateFileError::PartDamaged`] of `control` where the ledger of the node does not copy whole
/// and `fresh` is not asked, and the errors of the build, of its checks and of its publication.
pub fn restored_in_place(
    state_root: &Path,
    accounts: Option<&Path>,
    witness: super::RestoreWitness,
    fresh: bool,
) -> Result<super::Built, StateFileError> {
    let folder = || {
        tempfile::tempdir()
            .map_err(|error| StoreError::failed("making a folder for a test ledger", &error))
    };
    let mut ledger = folder()?;
    let node = state_root.join(part::FILE);
    let found = match fresh || !node.exists() {
        true => super::LedgerFound::Absent,
        false => super::scratch_ledger(ledger.path(), &super::LedgerScratch::Whole(node.clone()))?,
    };
    match found {
        super::LedgerFound::Made => {}
        super::LedgerFound::Absent => {
            ledger = folder()?;
            super::scratch_ledger(ledger.path(), &super::LedgerScratch::Steps)?;
        }
        super::LedgerFound::Damaged { problem } => {
            return Err(StateFileError::PartDamaged {
                path: node,
                part: part::Part::Control,
                problem,
            });
        }
    }
    let sources = super::BuildSources {
        accounts,
        witness,
        query_log: super::QueryLogSource::Node,
    };
    let build = super::restore_build(state_root, state_root, &sources)?;
    let built = super::restore_built(build, &ledger.path().join(part::FILE))?;
    let pinned = crate::backup::PinnedRoot::open(state_root)?;
    let held = crate::auth_lock::AuthLock::take_waiting(state_root, || {})?;
    let restored = crate::publish::Restored {
        fingerprint: String::from("a test"),
        selection: Vec::new(),
    };
    crate::backup::publish_restore(&pinned, &held, restored)?;
    Ok(built)
}

/// The fallback of the hooks that every build of the tests calls: with no debug assertions there is no
/// copy, and the start makes the file.
#[cfg(not(any(test, debug_assertions)))]
mod hooks {
    /// [`super::state_file`], with no copy.
    pub(super) fn state_file_in(state_root: &std::path::Path) -> Result<(), super::StateFileError> {
        super::state_file(state_root)
    }
}

/// What breaks a table, holds the lock of the file, hooks a write or drops the serial witness, and
/// the ledger at given steps: only in a build with debug assertions or the tests, so a release
/// build of the tests of another crate has none of it.
#[cfg(any(test, debug_assertions))]
pub(crate) mod hooks {
    use super::*;

    use rusqlite::{Connection, OptionalExtension as _};

    /// Make what [`state_file`] makes, where no state file stands, for a test of what comes after a
    /// start. A root that holds no file gets a copy of the files that one make in the process gave, the
    /// witness with them, and then a lineage and a time of its own in the one row of the witness
    /// ([`identify`]). The steps of the parts take most of the time of a short test.
    ///
    /// # Errors
    ///
    /// The errors of [`state_file`] and of the open of the witness.
    pub(super) fn state_file_in(state_root: &Path) -> Result<(), StateFileError> {
        if holds_no_file(state_root)? {
            static MADE: std::sync::OnceLock<Vec<Made>> = std::sync::OnceLock::new();
            copied_into(state_root, &MADE, || made(true))?;
            let own = "made_at = unixepoch(), lineage = randomblob(16)";
            return Ok(identify(state_root, own)?);
        }
        state_file(state_root)
    }

    /// Set the time and the lineage in the one store row of the witness of `state_root`, the only
    /// identity that the file of a new root holds.
    fn identify(state_root: &Path, set: &str) -> Result<(), StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed("giving a witness of a test its identity", &error)
        };
        let connection = Connection::open(state_root.join(part::FILE)).map_err(failed)?;
        let rows = connection
            .execute(&format!("UPDATE store SET {set}"), [])
            .map_err(failed)?;
        match rows {
            1 => Ok(()),
            _ => Err(StoreError::refused(&format!(
                "a new witness holds {rows} store rows"
            ))),
        }
    }

    /// [`state_file`] where no state file stands, and nothing where one does: the step that the binary
    /// runs before it opens a manager, for a test that opens a manager on a root that no start took.
    /// The new file holds every part but `serials` ([`witness_dropped`]), so the serial witness of
    /// such a test starts as a first start, with no part and no mark, as before any start of the
    /// witness.
    ///
    /// A root that holds no file gets a copy of the files that this makes in an empty root, which one
    /// make in a process gives: every step of every part takes most of the time of a short test. The
    /// copy shares nothing with another root: its rows are the versions of the parts and three counters
    /// at their start, so no identity and no time, and each file is new. A root that holds any file
    /// gets its state file by the make itself, whose answer can depend on what stands there.
    ///
    /// # Errors
    ///
    /// The errors of [`state_file`] and of [`witness_dropped`], each as a [`StoreError`].
    pub fn state_file_where_none(state_root: &Path) -> Result<(), StoreError> {
        if holds_no_file(state_root)? {
            static MADE: std::sync::OnceLock<Vec<Made>> = std::sync::OnceLock::new();
            return copied_into(state_root, &MADE, || made(false));
        }
        if state_file_made(state_root)? {
            witness_dropped(state_root)?;
        }
        Ok(())
    }

    /// Whether `state_root` stands and holds nothing but directories, as before its first start, and no
    /// generation that a start left.
    pub(super) fn holds_no_file(state_root: &Path) -> Result<bool, StoreError> {
        let failed = |error| StoreError::failed("looking at a state root", &error);
        if !state_root.is_dir() || !crate::state_file::shows_a_first_start(state_root)? {
            return Ok(false);
        }
        for entry in std::fs::read_dir(state_root).map_err(failed)? {
            let kind = entry.and_then(|entry| entry.file_type()).map_err(failed)?;
            if !kind.is_dir() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// A file of a state root: its name, its mode and its bytes.
    struct Made {
        name: std::ffi::OsString,
        mode: std::fs::Permissions,
        bytes: Vec<u8>,
    }

    /// The files that [`state_file_made`] and [`witness_dropped`] leave in an empty state root, and with
    /// `witness` those that an open of the witness leaves after them.
    fn made(witness: bool) -> Result<Vec<Made>, StoreError> {
        let failed = |error| StoreError::failed("reading a state root of a test", &error);
        let root = tempfile::tempdir().map_err(failed)?;
        state_file_made(root.path())?;
        witness_dropped(root.path())?;
        if witness {
            drop(SerialWitness::open(root.path())?);
            // A copy that gets no identity of its own shows at once.
            identify(root.path(), "made_at = 0, lineage = zeroblob(16)")?;
        }
        let mut files = Vec::new();
        for entry in std::fs::read_dir(root.path()).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            files.push(Made {
                name: entry.file_name(),
                mode: entry.metadata().map_err(failed)?.permissions(),
                bytes: std::fs::read(entry.path()).map_err(failed)?,
            });
        }
        Ok(files)
    }

    /// Write the files that `kept` holds into `state_root`, each as a new file. The first call for `kept`
    /// makes them with `make`.
    fn copied_into(
        state_root: &Path,
        kept: &std::sync::OnceLock<Vec<Made>>,
        make: impl FnOnce() -> Result<Vec<Made>, StoreError>,
    ) -> Result<(), StoreError> {
        use std::io::Write as _;
        let files = match kept.get() {
            Some(files) => files,
            None => {
                let files = make()?;
                kept.get_or_init(|| files)
            }
        };
        for made in files {
            let path = state_root.join(&made.name);
            std::fs::File::create_new(&path)
                .and_then(|mut file| {
                    file.set_permissions(made.mode.clone())?;
                    file.write_all(&made.bytes)
                })
                .map_err(|error| StoreError::failed("copying a state root of a test", &error))?;
        }
        Ok(())
    }

    /// Drop the part `serials` from the state file of `state_root` by hand, where it stands, with every
    /// other part kept: the loss of the serial witness alone, with the ledger and its mark in place. A
    /// start then makes the part again, with the mark of a lost history where the ledger holds
    /// `witness_since`.
    ///
    /// # Errors
    ///
    /// The errors of the open and of the drop.
    pub fn witness_dropped(state_root: &Path) -> Result<(), StoreError> {
        let path = state_root.join(part::FILE);
        let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
        let connection = Connection::open(&path).map_err(failed)?;
        let mut statements = String::from("BEGIN;");
        for table in sqlite_base::part::Part::Serials.tables() {
            statements.push_str(&format!("DROP TABLE IF EXISTS \"{table}\";"));
        }
        statements.push_str("DELETE FROM schema_parts WHERE part = 'serials'; COMMIT;");
        connection.execute_batch(&statements).map_err(failed)
    }

    /// Write the rows of the part `query_log` in the state file of `state_root` by hand, as the log
    /// writes them: a store row, the reserved end `reserved`, and one record of a redaction for each of
    /// `records`, its job, its request and who asked. The file and its part stand already.
    ///
    /// # Errors
    ///
    /// The errors of the open and of the writes.
    pub fn query_log_logged(
        state_root: &Path,
        reserved: i64,
        records: &[(i64, i64, &str)],
    ) -> Result<(), StoreError> {
        let path = state_root.join(part::FILE);
        let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
        let connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(failed)?;
        connection
            .execute_batch(&format!(
                "INSERT OR REPLACE INTO query_log_store VALUES \
                 (1, x'000102030405060708090a0b0c0d0e0f', 1000, 0);
                 INSERT OR REPLACE INTO query_log_ids VALUES (1, {reserved});"
            ))
            .map_err(failed)?;
        for (job, request, who) in records {
            connection
                .execute(
                    "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, \
                     deleted) VALUES (?1, ?2, 5, 'name', 3, ?3, '[]')",
                    rusqlite::params![job, request, who],
                )
                .map_err(failed)?;
        }
        Ok(())
    }

    /// The rows of the part `query_log` of the state file at `file`, read by hand: the reserved end,
    /// and the job, the request and who asked of each record of a redaction, in the order of their
    /// ids. None where the file holds no part.
    ///
    /// # Errors
    ///
    /// The errors of the open and of the reads.
    pub fn query_log_read(file: &Path) -> Result<Option<QueryLogRows>, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::unopenable(file, &error);
        let connection =
            Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(failed)?;
        let made: Option<i64> = connection
            .query_row(
                "SELECT version FROM schema_parts WHERE part = 'query_log'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        if made.is_none() {
            return Ok(None);
        }
        let reserved = connection
            .query_row("SELECT reserved FROM query_log_ids", [], |row| row.get(0))
            .optional()
            .map_err(failed)?;
        let mut statement = connection
            .prepare("SELECT job, request, who FROM query_log_redactions ORDER BY id")
            .map_err(failed)?;
        let records = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(failed)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(failed)?;
        Ok(Some((reserved, records)))
    }

    /// Damage a page of the records of the part `query_log` in the state file of `state_root`, closed
    /// and with no `-wal`: 400 long records go in by hand, and the first page past the second that
    /// holds one is filled with bytes that no page holds. Every other part keeps its pages.
    ///
    /// # Errors
    ///
    /// The errors of the open, of the writes and of the file.
    pub fn query_log_page_damaged(state_root: &Path) -> Result<(), StoreError> {
        let path = state_root.join(part::FILE);
        let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
        let connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(failed)?;
        connection
            .execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
                 INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
                 SELECT 100 + i, 0, i, 'name', 1, 'needle-of-the-records-' || printf('%0200d', i), NULL
                 FROM n;
                 PRAGMA journal_mode = DELETE;",
            )
            .map_err(failed)?;
        connection.close().map_err(|(_, error)| failed(error))?;
        let mut bytes = std::fs::read(&path)
            .map_err(|error| StoreError::failed("reading a state file", &error))?;
        let needle = b"needle-of-the-records-";
        let page = (2..bytes.len() / 4096)
            .find(|page| {
                bytes[page * 4096..(page + 1) * 4096]
                    .windows(needle.len())
                    .any(|window| window == needle)
            })
            .ok_or_else(|| {
                StoreError::failed("damaging a state file", &"no page holds a record")
            })?;
        bytes[page * 4096..(page + 1) * 4096].fill(0x5a);
        std::fs::write(&path, bytes)
            .map_err(|error| StoreError::failed("damaging a state file", &error))
    }

    /// Make the next read of the rows of the part named `part` on this thread, from the state file
    /// of a node or a copy of it for a check or a build, fail once with the extended code `code` of
    /// SQLite, as a disk that fails a read makes it fail. A read of a part of an archive is left
    /// alone.
    pub fn fail_the_next_read_of_rows(part: &str, code: i32) {
        crate::short_read::hooks::fail_the_next_read_of_rows(part, code);
    }

    /// Make the next attach of the accounts of a state file on this thread fail once with the
    /// extended code `code` of SQLite, as a disk that fails the read of the header of the file, or
    /// a process with no free descriptor, makes it fail.
    pub fn fail_the_next_attach_of_the_accounts(code: i32) {
        crate::short_read::hooks::fail_the_next_attach(crate::state_file::accounts::ATTACHED, code);
    }

    /// Where [`cut_inside`] cuts a state file: inside the overflow chain of a long value of a table
    /// of one part, or of `schema_parts`, a page that the parts share.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Cut {
        Accounts,
        /// A command of the ledger at `received`, which a start reads as unfinished.
        Ledger,
        /// A command of the ledger at `activated` that no revision runs, which a start does not
        /// read.
        FinishedLedger,
        /// The generation of the command of the newest revision, which a start reads.
        RunningCommand,
        Witness,
        /// The `name` of a row of the quarantine of the witness.
        Quarantine,
        /// The frames of a target of a decision of the signing.
        Frames,
        /// The evidence of a target of a decision of the signing.
        Evidence,
        QueryLog,
        Times,
        Shared,
    }

    impl Cut {
        /// The statement that adds a row whose value `?1` is long enough for a chain of several
        /// overflow pages.
        fn row(self) -> &'static str {
            match self {
                Self::Accounts => {
                    "INSERT INTO accounts (id, name, role, display, created_at, updated_at) \
                     VALUES ('cut', 'cut', 'viewer', ?1, 1, 1)"
                }
                Self::Ledger => {
                    "INSERT INTO commands (id, revision, origin, summary, state, received_at) \
                     VALUES ('cut', 999999, 'cut', ?1, 'received', 1)"
                }
                Self::FinishedLedger => {
                    "INSERT INTO commands (id, revision, origin, summary, state, received_at, \
                     finished_at) VALUES ('cut', 999999, 'cut', ?1, 'activated', 1, 2)"
                }
                Self::Witness => {
                    "INSERT INTO witness (apex, name, first, serial, digest_version, state, \
                     served_at, zone_id) VALUES (x'00', 'cut', 1, 1, 0, 'served', 1, ?1)"
                }
                Self::RunningCommand => {
                    "UPDATE commands SET generation = CAST(?1 AS BLOB) \
                     WHERE revision = (SELECT max(revision) FROM commands)"
                }
                Self::Quarantine => {
                    "INSERT INTO quarantine (apex, name, until, max_expire, command, old_first, \
                     old_last) VALUES (x'036375740000', ?1, 1, NULL, zeroblob(16), 1, 0)"
                }
                Self::Frames => {
                    "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, \
                     ends_hold, journal, first_sequence, frames, cleanup, state) \
                     VALUES ('cut', x'036375740000', 'cut', 'cut', 'stays', 'keep', 0, \
                     zeroblob(16), 1, CAST(?1 AS BLOB), 'none', 'done')"
                }
                Self::Evidence => {
                    "INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, \
                     ends_hold, evidence, evidence_at, cleanup, state) \
                     VALUES ('cut', x'036375740000', 'cut', 'cut', 'stays', 'keep', 0, ?1, 1, \
                     'none', 'done')"
                }
                Self::QueryLog => {
                    "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, \
                     deleted) VALUES (1, 0, 1, 'name', 1, 'cut', ?1)"
                }
                // Each long value of the part is a key, which `integrity_check` reads to check the
                // order of the keys, so the check of the part meets the cut before the read of the
                // rows does.
                Self::Times => {
                    "INSERT INTO times (zone, digest, ttl, off, at) \
                     VALUES (?1, zeroblob(32), 1, 0, 1)"
                }
                Self::Shared => "INSERT INTO schema_parts (part, version) VALUES (?1, 1)",
            }
        }
    }

    /// Cut the state file of `state_root` inside a page, as a copy that was cut short leaves it,
    /// at `at`. A row with a long value gets a chain of overflow pages at the end of the file, with
    /// the constraints of the columns and the foreign keys off. The last two pages of the chain trade
    /// places, with their pointers and their entries in the map of the pointers, so that the last
    /// page of the file is in the middle of the chain. Then the file ends in the middle of that page. The header still
    /// counts the whole page, so SQLite reads the page directly and finds the end of the file:
    /// `SQLITE_IOERR_SHORT_READ`. Nothing else of the file is damaged. The file must be closed.
    ///
    /// # Errors
    ///
    /// The errors of the open, of the write and of the file, and a refusal where the chain of the
    /// row is not the last pages of the file, as a free page that the row took leaves it.
    pub fn cut_inside(state_root: &Path, at: Cut) -> Result<(), StoreError> {
        let path = state_root.join(part::FILE);
        let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
        let refused = |why: &str| StoreError::failed("cutting a state file", &why.to_owned());
        let connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(failed)?;
        connection
            .execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .map_err(failed)?;
        let changed = connection
            .execute(at.row(), ["d".repeat(5 * 4096)])
            .map_err(failed)?;
        if changed != 1 {
            return Err(refused("the statement of the place changed no row"));
        }
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .map_err(failed)?;
        connection.close().map_err(|(_, error)| failed(error))?;
        let mut bytes = std::fs::read(&path)
            .map_err(|error| StoreError::failed("reading a state file", &error))?;
        let size = 4096;
        if bytes.get(16..18) != Some(&[0x10, 0x00][..]) || bytes.len() % size != 0 {
            return Err(refused("the file has no pages of 4096 octets"));
        }
        let last = bytes.len() / size;
        let next = |bytes: &[u8], page: usize| {
            let at = (page - 1) * size;
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let number = |page: usize| u32::try_from(page).unwrap_or(u32::MAX);
        if last < 4
            || next(&bytes, last - 2) != number(last - 1)
            || next(&bytes, last - 1) != number(last)
            || next(&bytes, last) != 0
        {
            return Err(refused(
                "the chain of the row is not the last pages of the file",
            ));
        }
        let (head, tail) = bytes.split_at_mut((last - 1) * size);
        head[(last - 2) * size..].swap_with_slice(&mut tail[..size]);
        bytes[(last - 3) * size..][..4].copy_from_slice(&number(last).to_be_bytes());
        bytes[(last - 1) * size..][..4].copy_from_slice(&number(last - 1).to_be_bytes());
        bytes[(last - 2) * size..][..4].copy_from_slice(&[0; 4]);
        // With auto-vacuum, the map of the pointers on page 2 names the page before each page of
        // the chain, so the two pages that traded places trade their entries too.
        if bytes[52..56] != [0; 4] {
            let entry = |page: usize| size + 5 * (page - 3);
            if last >= size / 5 + 2 || bytes[entry(last)] != 4 || bytes[entry(last - 1)] != 4 {
                return Err(refused("the map of the pointers does not hold the chain"));
            }
            bytes[entry(last)..][1..5].copy_from_slice(&number(last - 2).to_be_bytes());
            bytes[entry(last - 1)..][1..5].copy_from_slice(&number(last).to_be_bytes());
        }
        bytes.truncate((last - 1) * size + size / 2);
        std::fs::write(&path, bytes)
            .map_err(|error| StoreError::failed("cutting a state file", &error))
    }

    /// Drop the part `query_log` from the state file of `state_root` by hand, with every other part
    /// kept: the file of a build before the part moved into it, which the next start gives the part.
    ///
    /// # Errors
    ///
    /// The errors of the open and of the drop.
    pub fn query_log_dropped(state_root: &Path) -> Result<(), StoreError> {
        let path = state_root.join(part::FILE);
        let failed = |error: rusqlite::Error| StoreError::unopenable(&path, &error);
        let connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(failed)?;
        let mut statements = String::from("BEGIN;");
        for table in sqlite_base::part::Part::QueryLog.tables() {
            statements.push_str(&format!("DROP TABLE IF EXISTS \"{table}\";"));
        }
        statements.push_str("DELETE FROM schema_parts WHERE part = 'query_log'; COMMIT;");
        connection.execute_batch(&statements).map_err(failed)
    }

    /// The version of the part `control` of the state file of `state_root`, through a read-only
    /// connection to a file that nothing changes (`immutable=1`), so the read migrates nothing and
    /// writes no file. A file with no part reads 0.
    ///
    /// # Errors
    ///
    /// The errors of the open and of the read.
    pub fn ledger_version_read_only(state_root: &Path) -> Result<u32, StoreError> {
        let path = super::super::file_in(state_root);
        let connection = Connection::open_with_flags(
            format!(
                "file:{}?mode=ro&immutable=1",
                crate::control::uri_path(&path)
            ),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
        let found: Option<u32> = connection
            .query_row(
                "SELECT max(version) FROM schema_parts WHERE part = 'control'",
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        Ok(found.unwrap_or(0))
    }

    /// Make the state file of `state_root`, which holds none, with the part `control` at its first
    /// `steps` steps alone, as an older build left it, and every other part at this build, and give
    /// the connection of the make, an administrator. A count past the last takes every step. The
    /// directory is made where it does not stand.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] where a state file stands, and the errors of the make and the steps.
    pub(crate) fn ledger_through(
        state_root: &Path,
        steps: usize,
    ) -> Result<Connection, StoreError> {
        let path = state_root.join(part::FILE);
        if super::super::stands(&path)? {
            return Err(StoreError::refused(&format!(
                "{} stands, and an older ledger goes only into a new state file",
                path.display()
            )));
        }
        let migrations = crate::control::MIGRATIONS;
        ledger_with(&path, migrations.get(..steps).unwrap_or(migrations))
    }

    /// The part `control` of the state file `path` at the steps `migrations`: in a new file in
    /// write-ahead logging, with every other part at this build, where none stands, and else in the
    /// file that stands, brought to those steps. Gives a connection of an administrator to the file.
    /// The directory is made where it does not stand.
    ///
    /// # Errors
    ///
    /// The errors of the make, the open and the steps.
    pub(crate) fn ledger_with(
        path: &Path,
        migrations: &[crate::open::Migration],
    ) -> Result<Connection, StoreError> {
        let root = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(root)
            .map_err(|error| StoreError::failed("making the state root", &error))?;
        let connection = match super::super::stands(path)? {
            true => part::open_administrator(root)?,
            false => {
                let connection = part::make(path)?;
                // In write-ahead logging, as the first open of a start leaves the file, so a reader of
                // a test does not hold off a writer.
                connection
                    .query_row("PRAGMA journal_mode = WAL", [], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|error| StoreError::unopenable(path, &error))?;
                for (part, steps) in super::super::PARTS {
                    if part != part::Part::Control {
                        part::migrate_part(&connection, path, part, steps)?;
                    }
                }
                connection
            }
        };
        part::migrate_part(&connection, path, part::Part::Control, migrations)?;
        Ok(connection)
    }

    /// A database of the part `serials` alone at `path`, as an archive carries it, made with the first
    /// `steps` steps of the part, so a test writes the copy of an older build by hand on the connection
    /// that it gives.
    ///
    /// # Errors
    ///
    /// The errors of the make of the database and of the steps.
    #[cfg(test)]
    pub(crate) fn witness_part_at(
        path: &Path,
        steps: usize,
    ) -> Result<rusqlite::Connection, StoreError> {
        let connection = part::make(path)?;
        let steps = crate::witness::MIGRATIONS.get(..steps).ok_or_else(|| {
            StoreError::refused(&format!("the part has fewer steps than {steps}"))
        })?;
        part::migrate_part(&connection, path, part::Part::Serials, steps)?;
        Ok(connection)
    }

    /// The tables that [`break_table`] takes, the ones that the part checks at its open.
    const TABLES: [&str; crate::auth::TABLES.len()] = crate::auth::TABLES;

    /// Rename `table` of the part `auth` of the state file under `state_root`, through a connection of
    /// its own, while a store may have it open. Every later read or write of that table fails with a
    /// store error. Only `state` touches the file, so a test of the API that needs a store which fails
    /// at one step calls this and not SQLite. A name that is not a table of the part is refused, so
    /// the call runs one statement on a known table and nothing else.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for a name that is not a table of the part, and the errors of SQLite.
    pub fn break_table(state_root: &Path, table: &str) -> Result<(), StoreError> {
        renamed(state_root, table, table, &format!("{table}_broken"))
    }

    /// Give a table that [`break_table`] renamed its name back, so the store works again.
    ///
    /// # Errors
    ///
    /// As [`break_table`].
    pub fn mend_table(state_root: &Path, table: &str) -> Result<(), StoreError> {
        renamed(state_root, table, &format!("{table}_broken"), table)
    }

    /// Rename `from` to `to`, where both are made of `table`. It has to be a table of the part.
    fn renamed(state_root: &Path, table: &str, from: &str, to: &str) -> Result<(), StoreError> {
        if !TABLES.contains(&table) {
            return Err(StoreError::refused(&format!(
                "{table} is not a table of the store"
            )));
        }
        let path = state_root.join(part::FILE);
        let connection =
            Connection::open(&path).map_err(|error| StoreError::unopenable(&path, &error))?;
        connection
            .execute(&format!("ALTER TABLE {from} RENAME TO {to}"), [])
            .map(|_| ())
            .map_err(|error| StoreError::failed("renaming a table", &error))
    }

    /// Give each group of accounts in the state file at `path` the role `word`, which this build does
    /// not have to know, through a connection of its own: a file that a later build wrote. So a test
    /// of the API has rights that do not read, with no SQLite of its own.
    ///
    /// # Errors
    ///
    /// The errors of SQLite.
    pub fn unknown_role_of_a_group(path: &Path, word: &str) -> Result<(), StoreError> {
        let connection =
            Connection::open(path).map_err(|error| StoreError::unopenable(path, &error))?;
        connection
            .execute("UPDATE account_groups SET role = ?1", [word])
            .map(|_| ())
            .map_err(|error| StoreError::failed("changing the role of a group", &error))
    }

    /// A connection of its own that holds the write lock of the state file, as a `tadoru accounts`
    /// command holds it in its transaction. Dropped, it gives the lock back.
    #[derive(Debug)]
    pub struct WriteHeld(Connection);

    impl Drop for WriteHeld {
        fn drop(&mut self) {
            let _ = self.0.execute_batch("ROLLBACK");
        }
    }

    /// Take the write lock of the state file under `state_root` on a connection of its own, so a write
    /// of a part waits for it, with the lock of that part held.
    ///
    /// # Errors
    ///
    /// The errors of SQLite.
    pub fn hold_writes(state_root: &Path) -> Result<WriteHeld, StoreError> {
        let path = state_root.join(part::FILE);
        let connection =
            Connection::open(&path).map_err(|error| StoreError::unopenable(&path, &error))?;
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| StoreError::failed("holding the write lock", &error))?;
        Ok(WriteHeld(connection))
    }

    /// A point of a write of the state file where a test runs a hook once, on the thread of the write.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WritePoint {
        /// In a write of the times of records, after its rows and before its commit: the lock of the
        /// file is held.
        TimesBeforeCommit,
        /// In a write of an account command, at the first time that the begin of its transaction
        /// finds the lock of the file held by another writer, as SQLite tells it: the command waits
        /// from there.
        CommandBusy,
    }

    /// The hooks that wait for their point, by point, on this thread.
    type Hooks = Vec<(WritePoint, Box<dyn FnOnce()>)>;

    thread_local! {
        static HOOKS: std::cell::RefCell<Hooks> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Run `hook` once, at the next `point` that a write on this thread reaches.
    pub fn at_the_next(point: WritePoint, hook: impl FnOnce() + 'static) {
        HOOKS.with(|hooks| hooks.borrow_mut().push((point, Box::new(hook))));
    }

    /// The write on this thread reached `point`: run the first hook that waits for it.
    pub(crate) fn reached(point: WritePoint) {
        let hook = HOOKS.with(|hooks| {
            let mut hooks = hooks.borrow_mut();
            let found = hooks.iter().position(|(at, _)| *at == point)?;
            Some(hooks.remove(found).1)
        });
        if let Some(hook) = hook {
            hook();
        }
    }

    thread_local! {
        /// Where a hook waits for [`WritePoint::CommandBusy`]: when the begin started, and how long the
        /// command waits for the lock of the file.
        static WAITING: std::cell::Cell<Option<(std::time::Instant, std::time::Duration)>> =
            const { std::cell::Cell::new(None) };
    }

    /// Before the begin of a write of a command on `connection`, which waits up to `wait`: where a hook
    /// waits for [`WritePoint::CommandBusy`] on this thread, a handler of SQLite in place of its busy
    /// timeout, which runs the hook at the first busy answer and then waits as the timeout waits, up
    /// to `wait`. It says whether it put the handler in place.
    pub(crate) fn watch_busy(connection: &mut Connection, wait: std::time::Duration) -> bool {
        let hooked = HOOKS.with(|hooks| {
            hooks
                .borrow()
                .iter()
                .any(|(at, _)| *at == WritePoint::CommandBusy)
        });
        if !hooked {
            return false;
        }
        WAITING.with(|waiting| waiting.set(Some((std::time::Instant::now(), wait))));
        connection.busy_handler(Some(busy)).is_ok()
    }

    /// After the write: the busy timeout of `wait` again, where [`watch_busy`] put its handler in
    /// place.
    pub(crate) fn unwatch_busy(
        connection: &mut Connection,
        watched: bool,
        wait: std::time::Duration,
    ) {
        if watched {
            WAITING.with(|waiting| waiting.set(None));
            let _ = connection.busy_timeout(wait);
        }
    }

    /// The handler of [`watch_busy`]: `tries` is how many times SQLite called it for this begin.
    fn busy(tries: i32) -> bool {
        if tries == 0 {
            reached(WritePoint::CommandBusy);
        }
        let Some((began, wait)) = WAITING.with(std::cell::Cell::get) else {
            return false;
        };
        if began.elapsed() >= wait {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        true
    }

    /// Run `run` once on this thread, right after the next open of the ledger to read alone takes its
    /// snapshot and passes its check: for a test of a command that runs beside a read of the ledger
    /// with the server stopped.
    pub fn after_the_next_read_alone_open(run: impl FnOnce() + 'static) {
        crate::ControlStore::after_the_next_read_alone_open_for_tests(run);
    }
}

#[cfg(any(test, debug_assertions))]
pub use hooks::{
    Cut, WriteHeld, WritePoint, after_the_next_read_alone_open, at_the_next, break_table,
    cut_inside, fail_the_next_attach_of_the_accounts, fail_the_next_read_of_rows, hold_writes,
    ledger_version_read_only, mend_table, query_log_dropped, query_log_logged,
    query_log_page_damaged, query_log_read, state_file_where_none, unknown_role_of_a_group,
    witness_dropped,
};
#[cfg(test)]
pub(crate) use hooks::{ledger_through, witness_part_at};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
