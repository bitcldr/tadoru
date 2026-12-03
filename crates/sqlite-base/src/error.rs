//! What can go wrong reading or writing a state database.

use std::path::{Path, PathBuf};

/// A store could not be opened, migrated, read or written.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The file could not be opened, or the directory around it refused.
    #[error("{path}: {problem}")]
    Unopenable { path: PathBuf, problem: String },

    /// The file is not a database, or is damaged: SQLite answered `SQLITE_NOTADB` or
    /// `SQLITE_CORRUPT`. A retry reads the same file, unlike a full disk or a lock, which is an
    /// [`StoreError::Unopenable`]. A caller tells the two apart by the variant, not by the text.
    #[error("{path}: {problem}")]
    NotADatabase { path: PathBuf, problem: String },

    /// Another process holds the state root's lock.
    ///
    /// Its own variant, because a caller's advice depends on it. "Stop the server" is the
    /// answer to this and the wrong answer to a permission error on the same file. Found by
    /// review of what `tadoru restore` prints.
    #[error(
        "{path}: is locked by another process. One Tadoru process at a time holds this \
         lock, and it holds it while it writes configuration generations, backs up or \
         restores. Stop the one that is running, or use another --data-dir"
    )]
    Owned { path: PathBuf },

    /// The database is at a version this binary does not know.
    ///
    /// Refusing to start is the point. Down-migrations are not written, and an
    /// older binary reading a newer schema misreads columns without saying so.
    #[error(
        "{path} is at schema version {found} and this build knows {known}. \
         An older build must not run against a newer database"
    )]
    SchemaFromTheFuture {
        path: PathBuf,
        found: u32,
        known: u32,
    },

    /// A part of the state file is at a version this build does not know. The other parts of the
    /// file open as they are.
    #[error(
        "{path}: the part {part} is at schema version {found} and this build knows {known}. An \
         older build must not run against a newer database"
    )]
    PartFromTheFuture {
        path: PathBuf,
        part: &'static str,
        found: u32,
        known: u32,
    },

    /// The open of a part found no state file. Only a start of the server and a restore make it,
    /// so no other opener makes one, which would hide a lost file.
    #[error("{path} does not exist: no server made it yet. Start the server once, then try again")]
    NoStateFile { path: PathBuf },

    /// The open of a part found the marker of a publication of a new state file. The file that the
    /// publication stages can replace whatever this open would write, so nothing was opened.
    #[error(
        "{marker} stands: a new state file is being put in place. Start the server to finish it, \
         or run the same restore again, then try again"
    )]
    PublicationPending { marker: PathBuf },

    /// The name of the state file holds a file that is not the state file of this server: no
    /// database, or a database of another program by its application id. The problem says what the
    /// open left of the file: a refusal before the open of SQLite changes nothing.
    #[error("{path} is not the state file of this server: {problem}")]
    NotTheStateFile { path: PathBuf, problem: String },

    /// A migration did not finish. The database is still at its old version,
    /// because each migration runs inside a transaction.
    #[error("{path}: migration to version {version} failed: {problem}")]
    MigrationFailed {
        path: PathBuf,
        version: u32,
        problem: String,
        /// SQLite answered `SQLITE_ERROR`: the schema that the migration found is not the one
        /// that its version names, such as a table that is gone or a column that stands already.
        /// A cause such as the disk or a lock answers another code.
        schema: bool,
    },

    /// A migration of the query log that rewrites its rows found too little free space for it,
    /// and did not begin: the copy of migration 10, or the fold of the names of migration 11.
    /// Nothing of the step is written, and the query log stays at the version before it.
    #[error(
        "{path}: the upgrade of the query log rewrites it, and needs {needed} bytes free on its \
         file system, where {free} are free. Free some space and start the server again, or move \
         the file away to start an empty log"
    )]
    NoRoom {
        path: PathBuf,
        needed: u64,
        free: u64,
    },

    /// A redaction of the query log found too little free space on the file system of the log for
    /// what it can write, and wrote nothing.
    #[error(
        "{path}: a redaction of {column} can write up to {needed} bytes on the disk of the query \
         log, where {free} are free. Nothing was cleared. Free some space on that disk, and ask \
         again"
    )]
    NoRoomToRedact {
        path: PathBuf,
        column: &'static str,
        needed: u64,
        free: u64,
    },

    /// A redaction of the query log found too little free space for its temporary files in the
    /// temporary directory of SQLite, on another file system than the log, and wrote nothing.
    #[error(
        "a redaction of {column} can write up to {needed} bytes of temporary files in \
         {directory}, where {free} are free. Nothing was cleared. Free some space there, or set \
         SQLITE_TMPDIR to a directory with room, and ask again",
        directory = directory.display()
    )]
    NoTempRoomToRedact {
        directory: PathBuf,
        column: &'static str,
        needed: u64,
        free: u64,
    },

    /// A statement failed.
    #[error("{operation}: {problem}")]
    Failed {
        operation: &'static str,
        problem: String,
    },

    /// A row held something this binary cannot read: a state or an origin
    /// written by another version, or a column that is not what it should be.
    #[error("{table} row {id} holds {problem}")]
    Unreadable {
        table: &'static str,
        id: String,
        problem: String,
    },

    /// A place in a journal that another command holds. A command finishes in its own places
    /// alone, so this is a journal changed by hand. The recovery writes the command off with it.
    #[error("sequence {sequence} of journal {journal} is the place of command {holder}")]
    PlaceHeld {
        /// The random id of the journal, in hexadecimal.
        journal: String,
        sequence: i64,
        holder: String,
    },

    /// A caller asked the store to hold something it will not hold, such as a name
    /// that breaks the rule in `tadoru_core::account`.
    ///
    /// The store checks this itself rather than trusting the caller, because the API
    /// and the command line are two callers and a third arrives with the cluster.
    #[error("{problem}")]
    Refused { problem: String },

    /// Each command id that a start of a record change drew names a command already. The route
    /// answers 503 for it by name, because a try again draws new ids.
    #[error(
        "each of the {draws} command ids drawn for a change of records names a command already"
    )]
    IdsTaken { draws: usize },

    /// The key of a record change has a row that waits for the recovery of the next start: a
    /// pending row of an earlier era, from before a restore, whose result that recovery settles,
    /// or a row past its window, settled with a journal, whose command stayed at `received`. The
    /// route answers 503 `recovery-owed` for it.
    #[error("an earlier change with the key {key} waits for the server to start again")]
    RecoveryOwed { key: String },

    /// The query log is still opening its database, which takes a while after an upgrade. A
    /// read and a piece of work answer this rather than wait behind the migration.
    #[error("the query log is opening its database. It takes a while after an upgrade")]
    Starting,

    /// The query log is not running: its database did not open, and the log says why.
    #[error("the query log is not running: its database did not open, and the log says why")]
    Off,

    /// A redaction of `client` came before the first reload of the privacy switches, and wrote
    /// nothing. It keeps the counts of each hour from the rows that wait first, and that fold
    /// needs the switches. The route answers 503 `privacy-not-read` for it. The server reloads the
    /// switches before it serves the API, so this is a guard.
    #[error(
        "the query log has not read the privacy settings yet, and a redaction of client folds \
         the rows that wait with them first. Nothing was cleared"
    )]
    PrivacyNotRead,

    /// A row of the serial witness holds a last serial at or past 2^31 from its first serial.
    /// No write makes such a row, so the file is damaged. It never reads as a row that
    /// is absent, which would let the apex start a new history. A read gives such a row apart, and
    /// a write over it fails with this.
    #[error(
        "the serial witness of {apex} holds serial {serial}, at or past 2^31 from its first \
         serial {first}, which no write of this server makes. Run `tadoru zone witness reset \
         {apex}` with the server stopped to start its history again"
    )]
    WitnessPastBound {
        /// The apex as text.
        apex: String,
        /// The apex in lowercased wire form, the key of the row.
        wire: Vec<u8>,
        first: u32,
        serial: u32,
    },

    /// The start found the serial witness lost, and could not make it again. It names the step that
    /// failed, and each file that it had moved aside by then, so the operator finds the evidence.
    /// The next start takes the loss up where this one stopped.
    #[error(
        "the serial witness was lost, and the start could not make it again: {step}: {problem}. \
         {}",
        moved_aside(.moved)
    )]
    WitnessRemake {
        step: &'static str,
        /// Each file that the start moved aside before the failure, where it went.
        moved: Vec<std::path::PathBuf>,
        problem: String,
    },

    /// A row of the copy of the serial witness in an archive holds a last serial at or past 2^31
    /// from its first serial. No write makes such a row, so the copy is damaged, and a restore
    /// merges nothing of it. A row left out could let the apex start a new history.
    #[error(
        "the copy of the serial witness in the archive holds serial {serial} of {apex}, at or \
         past 2^31 from its first serial {first}, which no write of this server makes. Restore \
         another archive, or run `tadoru zone witness reset {apex}` on the node that made the \
         archive and back it up again"
    )]
    WitnessCopyPastBound {
        /// The apex as text.
        apex: String,
        first: u32,
        serial: u32,
    },

    /// A write of the serial witness that its table of transitions does not allow, such as a
    /// serial that goes back. The batch writes nothing.
    #[error("the serial witness refuses the {kind} write of {apex}: {problem}")]
    WitnessRefused {
        apex: String,
        kind: &'static str,
        problem: String,
    },

    /// A batch that would leave the serial witness with more rows than its limit. The batch
    /// writes nothing.
    #[error("the serial witness would hold {rows} rows, past its limit of {limit}")]
    WitnessFull { rows: usize, limit: usize },

    /// An audited command needs a new quarantine row for `apex` while the quarantine of the serial
    /// witness holds its limit of apexes. The command writes nothing.
    #[error(
        "the quarantine of the serial witness holds {limit} apexes, its limit, so {apex} cannot \
         get the deadline of a new history, and the command writes nothing. A quarantine row of an \
         apex that no zone served since its command goes once its deadline passes"
    )]
    QuarantineFull { apex: String, limit: usize },

    /// A merge of a restore whose union of the quarantine rows of the copy and of this node would
    /// pass the limit of the quarantine. A row that the prune deletes counts on neither
    /// side. The merge writes nothing, because a row left out would drop the deadline of an apex.
    /// `earliest` is the earliest deadline of a row of the union whose apex has no witness row, in
    /// seconds since 1970: a place frees then. A row with a witness row stays until a command
    /// replaces it, and the witness holds at most as many rows as the quarantine, so a
    /// union past the limit holds a row with none.
    #[error(
        "a restore would leave {rows} apexes in the quarantine of the serial witness, past its \
         limit of {limit}, and merges nothing. A quarantine row of an apex with no zone goes once \
         its deadline passes, and the first one goes at {earliest} seconds since 1970: restore \
         again after it, or restore another archive"
    )]
    QuarantineUnionFull {
        rows: usize,
        limit: usize,
        earliest: i64,
    },

    /// A quarantine row of the copy of the serial witness in an archive holds a deadline past the
    /// latest one that a write of this server can hold by now: a command at the time of the restore
    /// plus 2^32 - 1 seconds. The copy is damaged, and a restore merges nothing of it, because the
    /// row would hold a place of the quarantine that no command frees.
    #[error(
        "the copy of the serial witness in the archive holds a quarantine row of {apex} with the \
         deadline {until}, past {bound}, the latest that a write of this server makes by now, in \
         seconds since 1970. The copy is damaged, and the restore merges nothing of it. Restore \
         another archive"
    )]
    QuarantineCopyPastBound {
        /// The apex as text.
        apex: String,
        until: i64,
        bound: i64,
    },

    /// An audited command names a lineage of the serial witness that the store does not have:
    /// the file was made again since the command wrote its audit row. The command writes nothing,
    /// and its audit row settles `unknown`.
    #[error(
        "command {command} names another serial witness than the one in place, which was made \
         again since"
    )]
    WitnessLineage { command: String },

    /// An audited command whose witness marked a lost history since its audit row. The command
    /// writes nothing, and its audit row settles `unknown`.
    #[error("the serial witness marked a lost history since command {command} started")]
    WitnessHistoryChanged { command: String },

    /// Step 2 of an audited command meets or writes other rows than its audit row names: another
    /// writer changed them since step 1, or the writes are not the intent. The command writes
    /// nothing, and its audit row settles `failed`.
    #[error("the rows of command {command} of the serial witness are not the rows it recorded")]
    WitnessIntentMismatch { command: String },

    /// An audited command of the serial witness that starts while the entry of another is open.
    /// Every writer settles the open entry first, so one is open at a time. A merge of a restore
    /// refuses it too: for an open entry of the witness in place, which the settle of the stores in
    /// place proves, and for an audit row at `received` in the ledger that the restore puts in
    /// place.
    #[error("the entry of command {command} of the serial witness is open: settle it first")]
    WitnessCommandOpen { command: String },

    /// The copy of the serial witness in an archive and the witness in place each hold an entry
    /// of the command with another fingerprint: one id names two intents. A restore merges nothing.
    #[error(
        "the archive and the serial witness in place each hold command {command} with another \
         intent"
    )]
    WitnessCommandConflict { command: String },

    /// A merge of a restore that adds entries of audited commands to the serial witness past what a
    /// restore fills. The last places belong to `accept`, `raise` and `reset`. The merge writes
    /// nothing.
    #[error(
        "a restore would leave {entries} entries of audited commands in the serial witness, past \
         the {limit} that a restore fills"
    )]
    WitnessAppliedFull { entries: usize, limit: usize },

    /// An audited command whose id names an entry of the serial witness already.
    #[error("the serial witness holds an entry of command {command} already")]
    WitnessCommandTaken { command: String },

    /// A name of the serial witness, `serials.sqlite`, its `-wal` or its `-shm`, holds something
    /// other than a regular file of one name: a link, a file of another kind, or a file with a
    /// second name. An open or a write there would reach a file that is not the state root's alone.
    /// Nothing was opened or changed. Its caller gives the way out, which depends on where the
    /// restore stands.
    #[error(
        "{} {why}, so the serial witness there is not the state root's alone, and nothing was \
         changed",
        path.display()
    )]
    WitnessNotPlain {
        path: std::path::PathBuf,
        why: String,
    },

    /// The copy of the serial witness in an archive does not read: it is no store, its integrity
    /// check fails, or a part of its schema or a row is wrong. A restore merges nothing of it.
    #[error(
        "the copy of the serial witness in the archive does not read: {problem}. The restore \
         merges nothing of it. Restore another archive"
    )]
    WitnessCopyDamaged { problem: String },

    /// The rewrite of a state store with the server stopped refused it, or stopped partway, and
    /// what it left of the store (see `crate::rewrite`).
    #[error("{file}: {problem}. {left}")]
    NotRewritten {
        /// The name of the store under the state root.
        file: &'static str,
        left: Left,
        problem: String,
    },
}

impl StoreError {
    /// The refusal of an open, from the error that caused it. A SQLite error with the code
    /// `NOTADB` or `CORRUPT` makes [`StoreError::NotADatabase`]. The error is looked at by its type
    /// so that the many callers keep their call.
    pub fn unopenable(path: &Path, error: &(impl std::fmt::Display + 'static)) -> Self {
        let sqlite = (error as &dyn std::any::Any).downcast_ref::<rusqlite::Error>();
        if let Some(rusqlite::Error::SqliteFailure(failure, _)) = sqlite
            && matches!(
                failure.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            )
        {
            return Self::NotADatabase {
                path: path.to_path_buf(),
                problem: error.to_string(),
            };
        }
        Self::Unopenable {
            path: path.to_path_buf(),
            problem: error.to_string(),
        }
    }

    pub fn failed(operation: &'static str, error: &impl std::fmt::Display) -> Self {
        Self::Failed {
            operation,
            problem: error.to_string(),
        }
    }

    pub fn refused(error: &impl std::fmt::Display) -> Self {
        Self::Refused {
            problem: error.to_string(),
        }
    }

    pub fn unreadable(
        table: &'static str,
        id: impl Into<String>,
        problem: impl Into<String>,
    ) -> Self {
        Self::Unreadable {
            table,
            id: id.into(),
            problem: problem.into(),
        }
    }
}

/// The files that a start moved aside, in words, for [`StoreError::WitnessRemake`].
fn moved_aside(moved: &[std::path::PathBuf]) -> String {
    match moved {
        [] => String::from("It moved nothing aside"),
        moved => format!(
            "It moved aside: {}",
            moved
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// What a rewrite that refused or stopped left of its store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// It refused before it held the store: every byte of the store is as it was.
    Unchanged,
    /// It refused while it held the store, before the rename. The store is the old file. SQLite
    /// folded its write-ahead log into it and put it in rollback-journal mode, which the next
    /// open sets back.
    SameRows,
    /// The name of the store points at a file that the rewrite did not check. Only a writer of the
    /// state root does this, between the check and the rename.
    Unchecked,
    /// The store is the new file, and the flush of the directory failed. A power cut can bring
    /// back the old file, which holds the same rows.
    Unflushed,
    /// The rename ran, and the name could not be read after it, so the rewrite does not know
    /// which file the name points at.
    Unknown,
}

impl std::fmt::Display for Left {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unchanged => "It is not replaced, and it is unchanged",
            Self::SameRows => "It is not replaced, and it holds the same rows",
            Self::Unchecked => {
                "Its name now points at a file that this rewrite did not check. Stop, and restore \
                 it from an archive"
            }
            Self::Unknown => {
                "The rename ran, and its name could not be read after it. Run the rewrite again, \
                 which reads the file again"
            }
            Self::Unflushed => {
                "It was replaced, and a power cut can still bring back the old file, which holds \
                 the same rows. Run the rewrite again"
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(code: i32) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None)
    }

    /// `NOTADB` and `CORRUPT` are a file that cannot be read; a full disk and a lock are not.
    /// Break: match on every `SqliteFailure`, and the full disk becomes `NotADatabase`.
    #[test]
    fn the_code_of_sqlite_tells_a_file_that_cannot_be_read_from_a_cause_that_passes() {
        let path = Path::new("/state/telemetry.sqlite");
        for code in [rusqlite::ffi::SQLITE_NOTADB, rusqlite::ffi::SQLITE_CORRUPT] {
            let found = StoreError::unopenable(path, &failure(code));
            assert!(matches!(found, StoreError::NotADatabase { .. }), "{code}");
        }
        for code in [rusqlite::ffi::SQLITE_FULL, rusqlite::ffi::SQLITE_BUSY] {
            let found = StoreError::unopenable(path, &failure(code));
            assert!(matches!(found, StoreError::Unopenable { .. }), "{code}");
        }
    }
}
