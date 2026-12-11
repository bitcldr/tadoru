//! `control.sqlite`: revisions, the command log, and the audit trail.
//!
//! One writer, which is the command applier. SQLite permits one writer anyway;
//! naming it means the serialization happens in code that can be reasoned about
//! rather than turning up as a busy error under load.
//!
//! This store records what happened and answers questions about it. It does not
//! know what a configuration file is: a command arrives as an identifier, an
//! origin and a summary, and the crate that owns the file format keeps the
//! meaning.

use std::path::{Path, PathBuf};

use read_alone::{READ_WAIT, read_alone_failed, sides_plain};
use rusqlite::{Connection, OptionalExtension, params};
use sqlite_base::part::Part;
use sqlite_base::write::WriteQueue;
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use crate::error::StoreError;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
use crate::open::open;
use crate::open::{Durability, Freed, Migration, open_versioned};
use crate::part_lock::{PartLock, Taken};

mod check;
mod read_alone;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod test_hooks;
/// A build without debug assertions holds no hooks of the ledger. A twin of their name makes such
/// a build fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod test_hooks {}
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use test_hooks::{LostTable, OnOpen};
mod freeze_statements;
mod journal_history;
mod ledger_prune;
pub mod node_copy;
pub use node_copy::{NodeCopy, NodeLedger, NodeMark};
mod record_changes;
mod witness_commands;
mod write;

use write::{Ending, Length, ended, kept_nothing};

pub use freeze_statements::{FreezeStatement, FreezeStating, Stated, StatedOn};
pub use journal_history::UnmatchedJournal;

pub use ledger_prune::{
    LEDGER_BATCH, LEDGER_DELETES, LEDGER_HOLD, LEDGER_KEEP_SECONDS, LEDGER_MARGIN_SECONDS,
    LedgerCounts, LedgerFrame,
};
pub use record_changes::{
    AnswerBody, Excerpt, JournalBases, JournalSpan, LinePlace, MAX_ANSWER, MAX_EXCERPT,
    MAX_PRUNE_ROWS, MAX_RECORD_LINES, PlacedRecordChange, PlacedResult, ProblemStatus,
    RECORD_CHANGE_WINDOW, RecordAdmission, RecordBound, RecordChange, RecordClass, RecordCounts,
    RecordKey, RecordKind, RecordLimits, RecordList, RecordOutcome, RecordOutcomes,
    RecordOverQuota, RecordPlace, RecordQuota, RecordRefusal, RecordRequest, RecordResult,
    RecordSettled, RecordSettlement, RecordStart, RecordStarted, RecordsVersion, RefusedLine,
    SettledRecordChange,
};

/// The file name inside the state root.
pub const FILE: &str = "control.sqlite";

/// The longest text this store keeps in a summary or a reason.
///
/// These arrive from a submitter, so they are bounded rather than trusted.
/// Longer text is cut, because losing the end of an explanation is better than
/// refusing to record that a change happened. Found by review.
pub const MAX_TEXT: usize = 4096;

/// The largest staged generation this store will hold.
///
/// A manifest of a few files is a few hundred bytes. This is room for a
/// thousand zones and a refusal past that, so a bug upstream cannot fill the
/// database through this column.
pub const MAX_GENERATION_BYTES: usize = 1 << 20;

/// The longest text of what one command changed ([`ControlStore::set_changes`]).
///
/// `config` names at most 64 files, and at most 32 settings of 256 bytes each for a file. A text
/// that is still longer, as names that TOML escapes many times over make it, is written by
/// `config` again with the files alone, which a few hundred bytes of path each keep far below
/// this. So no row holds more, and a page of 1000 rows of the history holds at most 64 MiB.
pub const MAX_CHANGES_BYTES: usize = 64 * 1024;

/// The most rows one query of the audit or of the revisions returns.
///
/// A caller asking for more gets this. A `usize` that reached SQLite as a
/// negative number meant no limit at all, which read the whole history while
/// holding the writer's lock. Found by review.
pub const MAX_AUDIT_ROWS: usize = 10_000;

/// Cut text to a length, on a character boundary.
/// Refuse the id of a command of a record change to every writer but the start of a record change,
/// which writes its own: the prefix `records:` is the audit of record changes,
/// and migration 12 holds it too.
fn not_a_record_change(id: &CommandId) -> Result<(), StoreError> {
    match id.as_str().starts_with("records:") {
        true => Err(StoreError::refused(
            &"the prefix records: is for the commands of record changes",
        )),
        false => Ok(()),
    }
}

fn truncated(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Every migration, in order. Append only; never edit one that has shipped.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
        CREATE TABLE commands (
            id            TEXT    PRIMARY KEY,
            revision      INTEGER NOT NULL UNIQUE,
            origin        TEXT    NOT NULL,
            actor         TEXT,
            summary       TEXT    NOT NULL,
            state         TEXT    NOT NULL,
            problem       TEXT,
            generation    BLOB,
            received_at   INTEGER NOT NULL,
            finished_at   INTEGER
        );
        CREATE INDEX commands_by_time ON commands (received_at);
        CREATE INDEX commands_by_state ON commands (state);
    ",
    },
    // The places of commands in the journals of zones: the random id of a journal and the
    // sequence number of a transaction, which the outcome of a command that writes a journal
    // records with it. A table of their own,
    // because one command can write to the journals of several zones. The highest sequence of
    // each journal is a table of its own too, because the rows of old commands go and that number
    // must not go with them: the places of a command go with it, and its highest stays. Both are
    // STRICT, so a value of another type is refused rather than kept. Review found both.
    Migration {
        version: 2,
        statements: "
            CREATE TABLE journal_places (
                command   TEXT    NOT NULL,
                journal   BLOB    NOT NULL CHECK (length(journal) = 16),
                sequence  INTEGER NOT NULL CHECK (sequence >= 0),
                PRIMARY KEY (journal, sequence),
                FOREIGN KEY (command) REFERENCES commands (id) ON DELETE CASCADE
            ) STRICT;
            CREATE INDEX journal_places_by_command ON journal_places (command);
            CREATE TABLE journal_highest (
                journal   BLOB    NOT NULL PRIMARY KEY CHECK (length(journal) = 16),
                sequence  INTEGER NOT NULL CHECK (sequence >= 0)
            ) STRICT;
        ",
    },
    // A command that makes no revision: a change of the records of a zone, which writes its journal
    // and makes no generation. SQLite cannot drop `NOT NULL` from a column, so
    // the table is made again with `revision` that can be empty, and the rows move across. The
    // runner turns foreign keys off for it, so `journal_places` keeps its rows, and checks them
    // before the commit. `UNIQUE` still holds for every revision, and lets several rows be empty.
    // The two partial indexes keep the audit and the last failure fast when updates are most of
    // the rows: each query names the condition of its index, which is how SQLite chooses it.
    Migration {
        version: 3,
        statements: "
            CREATE TABLE commands_new (
                id            TEXT    PRIMARY KEY,
                revision      INTEGER UNIQUE,
                origin        TEXT    NOT NULL,
                actor         TEXT,
                summary       TEXT    NOT NULL,
                state         TEXT    NOT NULL,
                problem       TEXT,
                generation    BLOB,
                received_at   INTEGER NOT NULL,
                finished_at   INTEGER
            );
            INSERT INTO commands_new
                (id, revision, origin, actor, summary, state, problem, generation, received_at,
                 finished_at)
              SELECT id, revision, origin, actor, summary, state, problem, generation, received_at,
                     finished_at
              FROM commands;
            DROP TABLE commands;
            ALTER TABLE commands_new RENAME TO commands;
            CREATE INDEX commands_audit ON commands (received_at, revision)
              WHERE origin <> 'dynamic-update';
            CREATE INDEX commands_refused_changes ON commands (state, received_at, revision)
              WHERE revision IS NOT NULL;
        ",
    },
    // The revision that was served when the command applier made a journal. A
    // generation first-marks a journal with history only where that revision is its parent's, so a
    // journal written before the parent, missing then and back since, is not marked onto the
    // parent's records. A table of its own, written before the file exists, because a place is
    // written after the append and goes with its command, and a recovered place cannot know the
    // revision.
    Migration {
        version: 4,
        statements: "
            CREATE TABLE journal_first_revision (
                journal   BLOB    NOT NULL PRIMARY KEY CHECK (length(journal) = 16),
                revision  INTEGER NOT NULL CHECK (revision >= 1)
            ) STRICT;
        ",
    },
    // What the start needs to tell a lost journal from one that was never made.
    // `journals` holds for each journal id its zone, the base and checksum of its header, and
    // whether its file was put in place. `recorded` orders the rows by when the ledger recorded
    // them, which the anchor and the remake read. `AUTOINCREMENT` keeps a number from coming
    // back. `remake` says that the journal keeps no frame of the journal it replaces.
    //
    // Each journal that the ledger saw before is in place, with base 0 and a checksum of zeros.
    // It has no zone, because the header of its file gives the zone. That is what the applier
    // always wrote, and no release holds a row without its file. Their order of recording is not
    // known, so they take the order of their ids.
    //
    // `command_zones` holds the zones of each command without a revision. The migration writes
    // none, so such a command with no zone is one from before this migration.
    //
    // `journal_links` holds the link from a journal to the journal that replaces it. The link goes
    // out of `replaces` and into `journal`. `UNIQUE` on `replaces` keeps a journal to at most one
    // link out, and the key on `journal` to at most one link in. The foreign key ties the link to
    // the row of the journal it goes into, with its `remake`, so the two flags cannot disagree. A
    // check keeps the point of a remake at 0. A later rebuild of `journals` must keep
    // `UNIQUE (journal, remake)`, because the foreign key needs it. `replaces` has no foreign key,
    // because a header can name a journal that the ledger never recorded. A remake with no journal
    // to replace has no link.
    //
    // No column but `recorded` and `zone` has a default, so a writer that forgets `in_place`
    // fails instead of recording a journal as in place. `zone` is NULL only for a row from before
    // this migration.
    Migration {
        version: 5,
        statements: "
            CREATE TABLE journals (
                recorded       INTEGER PRIMARY KEY AUTOINCREMENT,
                journal        BLOB    NOT NULL UNIQUE CHECK (length(journal) = 16),
                zone           TEXT    CHECK (zone <> ''),
                base           INTEGER NOT NULL CHECK (base >= 0),
                base_checksum  BLOB    NOT NULL CHECK (length(base_checksum) = 32),
                remake         INTEGER NOT NULL CHECK (remake IN (0, 1)),
                in_place       INTEGER NOT NULL CHECK (in_place IN (0, 1)),
                UNIQUE (journal, remake)
            ) STRICT;
            INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
              SELECT journal, NULL, 0, zeroblob(32), 0, 1 FROM (
                SELECT journal FROM journal_places
                UNION SELECT journal FROM journal_highest
                UNION SELECT journal FROM journal_first_revision
              )
              ORDER BY journal;
            CREATE TABLE command_zones (
                command  TEXT NOT NULL,
                zone     TEXT NOT NULL CHECK (zone <> ''),
                PRIMARY KEY (command, zone),
                FOREIGN KEY (command) REFERENCES commands (id) ON DELETE CASCADE
            ) STRICT;
            CREATE TABLE journal_links (
                journal   BLOB    NOT NULL PRIMARY KEY CHECK (length(journal) = 16),
                remake    INTEGER NOT NULL CHECK (remake IN (0, 1)),
                replaces  BLOB    NOT NULL UNIQUE
                                  CHECK (length(replaces) = 16 AND replaces <> zeroblob(16)),
                point     INTEGER NOT NULL CHECK (point >= 0),
                CHECK (remake = 0 OR point = 0),
                CHECK (journal <> replaces),
                FOREIGN KEY (journal, remake) REFERENCES journals (journal, remake)
            ) STRICT;
        ",
    },
    // The audit leaves out the RFC 2136 updates alone, which make no revision. A
    // command of origin `dynamic-update` that makes a revision, such as the checkpoint of a zone,
    // is a change of the configuration, and the audit lists it.
    Migration {
        version: 6,
        statements: "
            DROP INDEX IF EXISTS commands_audit;
            CREATE INDEX commands_audit ON commands (received_at, revision)
              WHERE revision IS NOT NULL OR origin <> 'dynamic-update';
        ",
    },
    // The records of ACME challenges. One row for each command of the record of a
    // challenge, written in the transaction of the row of the command: whether it adds or removes,
    // the digest of the zone, the owner and the value, which an add and its removal share, and for
    // a removal the add it removes. `held` says that the record of an add can stand, so its row
    // stays: until a removal of it settles as applied, gone or final.
    //
    // A removal that finishes `activated` lets its add go in a trigger, so every path that settles
    // one does it in the same commit: the applier, a removal that finds the record gone, and the
    // recovery of a start, which never rebuilds the command. A final refusal lets it go through
    // `ControlStore::fail_releasing`. Only an add of the same digest goes. An add known to have
    // written no transaction lets itself go through `ControlStore::fail_unwritten`. A failure of
    // another kind keeps it, such as a transaction that the recovery found at the place of another
    // command. The foreign key has no cascade, so nothing deletes the row of a command while it has
    // one here.
    Migration {
        version: 7,
        statements: "
            CREATE TABLE acme_records (
                command  TEXT    NOT NULL PRIMARY KEY,
                action   TEXT    NOT NULL CHECK (action IN ('add', 'remove')),
                digest   BLOB    NOT NULL CHECK (length(digest) = 32),
                removes  TEXT    CHECK ((action = 'remove') = (removes IS NOT NULL)),
                held     INTEGER NOT NULL CHECK (held IN (0, 1)),
                CHECK (action = 'add' OR held = 0),
                FOREIGN KEY (command) REFERENCES commands (id)
            ) STRICT;
            CREATE TRIGGER acme_removal_settles AFTER UPDATE OF state ON commands
              WHEN NEW.state = 'activated'
            BEGIN
              UPDATE acme_records SET held = 0
               WHERE action = 'add'
                 AND command = (SELECT removes FROM acme_records
                                 WHERE command = NEW.id AND action = 'remove')
                 AND digest = (SELECT digest FROM acme_records WHERE command = NEW.id);
            END;
        ",
    },
    // The record of each ACME command in words: the zone, the owner and the value, beside the
    // digest of them. The end of a restore gives a held add with no line of `challenges.toml` a
    // line from these, and a digest alone cannot give the value back. Empty in a row
    // from before this migration.
    Migration {
        version: 8,
        statements: "
            ALTER TABLE acme_records ADD COLUMN zone TEXT;
            ALTER TABLE acme_records ADD COLUMN owner TEXT;
            ALTER TABLE acme_records ADD COLUMN value TEXT;
        ",
    },
    // The stored result of each change of records through the API, and
    // then its triggers. `record_changes` says what each column and trigger holds.
    Migration {
        version: 9,
        statements: record_changes::MIGRATION_9,
    },
    Migration {
        version: 10,
        statements: record_changes::MIGRATION_10,
    },
    // What the quotas of record changes count, and the era of a restore.
    Migration {
        version: 11,
        statements: record_changes::MIGRATION_11,
    },
    // The audit of record changes, kept whole by the ledger.
    Migration {
        version: 12,
        statements: record_changes::MIGRATION_12,
    },
    // The index of the prune of the ledger.
    Migration {
        version: 13,
        statements: ledger_prune::MIGRATION_13,
    },
    // The stamp of the prune of the ledger.
    Migration {
        version: 14,
        statements: ledger_prune::MIGRATION_14,
    },
    // The index of migration 13 goes, since the stamp took its place.
    Migration {
        version: 15,
        statements: ledger_prune::MIGRATION_15,
    },
    // What each command changed, by file and by setting, as TOML text that `config` writes and
    // reads. `ADD COLUMN` touches no row, so it costs
    // the same for any size of history, and a row from before this migration holds none.
    Migration {
        version: 16,
        statements: "ALTER TABLE commands ADD COLUMN changes TEXT;",
    },
    // The audit rows of the commands of the serial witness, and its mark.
    Migration {
        version: 17,
        statements: witness_commands::MIGRATION_17,
    },
    // The prune of the ledger takes the finished moves of the serial witness too.
    Migration {
        version: 18,
        statements: ledger_prune::MIGRATION_18,
    },
    // Whether the writer of a cut or a remake read the journal that it replaced to its end, so the
    // freeze state carried over. A first journal holds none, and so does a row from
    // before this migration, which the start reads as a replacement that did not read.
    Migration {
        version: 19,
        statements: "
            ALTER TABLE journals ADD COLUMN freeze_read TEXT
                CHECK (freeze_read IS NULL OR freeze_read IN ('read', 'unread', 'held'));
        ",
    },
    // The intent of version 2 of an audited command of the serial witness: the stated EXPIRE and
    // the quarantine row of each apex. An older build refuses the file after
    // it, as after any migration.
    Migration {
        version: 20,
        statements: witness_commands::MIGRATION_20,
    },
    // The statements of a freeze state of `tadoru zone journal settle-freeze`. A build before this
    // migration refuses the file after it, as after any migration.
    Migration {
        version: 21,
        statements: freeze_statements::MIGRATION_21,
    },
    // The intent of version 3 of an audited command of the serial witness: the arcs of old
    // serials of each quarantine row and the stated arc. An older build
    // refuses the file after it, as after any migration.
    Migration {
        version: 22,
        statements: witness_commands::MIGRATION_22,
    },
    // The lists `replace`, `notes` and `file`, the kind of a row and the counts of an import.
    // SQLite changes no `CHECK` in place, so the table is built again.
    Migration {
        version: 23,
        statements: record_changes::MIGRATION_23,
    },
    // The prune of the ledger takes the finished expiry sweeps too.
    Migration {
        version: 24,
        statements: ledger_prune::MIGRATION_24,
    },
];

/// The query of [`ControlStore::last_failure`]. It names the condition of the index
/// `commands_refused_changes`, so SQLite reads that index.
const LAST_FAILURE: &str =
    "SELECT id, revision, origin, actor, summary, state, problem, generation,
        received_at, finished_at
     FROM commands WHERE state = ?1 AND revision IS NOT NULL
     ORDER BY received_at DESC, revision DESC LIMIT 1";

/// The query of [`ControlStore::revisions`]. `UNIQUE` on `revision` indexes it, so SQLite reads
/// the newest revisions from that index and the rows without one cost it nothing.
const REVISIONS: &str = "SELECT id, revision, origin, actor, summary, state, problem, generation,
        received_at, finished_at, changes
     FROM commands WHERE revision IS NOT NULL
     ORDER BY revision DESC LIMIT ?1";

/// The query of [`ControlStore::revisions`] for a page below a revision. `revision` is `UNIQUE`,
/// so SQLite seeks its index, and a page of old rows costs what the first page costs.
const REVISIONS_BEFORE: &str = "SELECT id, revision, origin, actor, summary, state, problem,
        generation, received_at, finished_at, changes
     FROM commands WHERE revision IS NOT NULL AND revision < ?2
     ORDER BY revision DESC LIMIT ?1";

/// The query of [`ControlStore::audit`]. It names the condition of the index `commands_audit`,
/// so SQLite reads that index.
const AUDIT: &str = "SELECT id, revision, origin, actor, summary, state, problem, generation,
        received_at, finished_at
     FROM commands WHERE received_at >= ?1
       AND (revision IS NOT NULL OR origin <> 'dynamic-update')
     ORDER BY received_at DESC, revision DESC LIMIT ?2";

/// One command as it was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub id: CommandId,
    /// Allocated when the command was recorded, in the same transaction, so a
    /// number is never handed out for a change that was not written down. `None` for a command
    /// that makes no revision, such as an RFC 2136 update ([`ControlStore::record_without_revision`]).
    pub revision: Option<Revision>,
    pub origin: ChangeOrigin,
    /// What the command asked for, in words, for somebody reading the log.
    pub summary: String,
    pub state: CommandState,
    /// Why it failed, when it did.
    pub problem: Option<String>,
    /// What was staged, as the applier wrote it down.
    ///
    /// Opaque here. A restart has to activate a command left at `staged`, and
    /// activating a generation needs its manifest, its parent and its
    /// deletions. Recomputing them from the directory would prove the directory
    /// matches itself and nothing about what was meant to be there. So the
    /// applier stores what it staged and this keeps the bytes, which is how the
    /// store records it without knowing what a configuration file is.
    /// Found by review.
    pub generation: Option<Vec<u8>>,
    /// Seconds since the Unix epoch.
    pub received_at: UnixSeconds,
    pub finished_at: Option<UnixSeconds>,
    /// What the command changed, by file and by setting, as the applier wrote it down
    /// ([`ControlStore::set_changes`]). Opaque here, as `generation` is. `None` for a row from
    /// before migration 16, for a command that did not get as far as a set of files, and in the
    /// rows of the audit, the last failure and the recovery, which do not read it.
    pub changes: Option<String>,
}

/// Revisions, commands, and the audit trail.
pub struct ControlStore {
    /// One connection behind its mutex rather than a pool. There is one writer by design, the
    /// operations are short, and a pool would add a way for two connections to
    /// hold two transactions against a database that permits one writer.
    connection: PartLock,
    path: PathBuf,
}

impl ControlStore {
    /// Open it under the state root, creating and migrating as needed.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        // A schema that this build did not make refuses before a migration runs on it.
        check::before_migrations(&path)?;
        // FAST: the ledger holds no secret, so a delete zeroes its cells and adds no
        // write. The pages that the prune frees keep their bytes.
        let (mut connection, before) =
            open_versioned(&path, Durability::Flush, Freed::ZeroedInPlace, MIGRATIONS)?;
        // Each write waits by the handler of its own deadline in the write queue, and a busy
        // timeout of SQLite would clear that handler: so the connection holds none.
        connection
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        // A damaged ledger refuses the open after its migration, and nothing makes it again.
        check::check(&connection)?;
        // The rebuild of migration 23 leaves the space of the old table in the file and its log.
        if (1..23).contains(&before) {
            record_changes::give_back(&mut connection, &path);
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        test_hooks::opened(&mut connection, &path, true)?;
        let store = Self {
            connection: PartLock::new(Part::Control, connection),
            path,
        };
        // The unfinished commands as the start decodes them: a value that this build does not
        // read is damage too, of the part, with the command named.
        store.unfinished().map_err(|error| match error {
            StoreError::Unreadable { table, id, problem } => StoreError::Unreadable {
                table,
                id: String::from(check::OF_THE_PART),
                problem: format!("{problem}, in the command {id}"),
            },
            other => other,
        })?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Close the store, and fold its write-ahead log into its file first: for the ledger that a
    /// restore stages, writes in its preflight and then puts in place, which copies the file alone.
    /// A write that stayed in the `-wal` would not reach the state root, such as the mark that the
    /// witness exists.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] where the checkpoint fails or leaves a frame in the log, where the
    /// close fails, and where a `-wal` with frames stands after the close.
    pub fn close(self) -> Result<(), StoreError> {
        let failed = |problem: String| StoreError::Failed {
            operation: "folding the log of the ledger into its file",
            problem,
        };
        let path = self.path;
        let connection = self
            .connection
            .into_inner()
            .ok_or_else(|| failed(String::from("a take of the connection never ended")))?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if FAIL_NEXT_CLOSE.with(|fail| fail.replace(false)) {
            return Err(failed(String::from("a test failed the checkpoint")));
        }
        // TRUNCATE, in the write queue of the process: every frame folded in, and the log cut to
        // nothing, or busy where another connection kept a frame in it.
        let folded = WriteQueue::of_the_process()
            .ask()
            .checkpoint(&connection)
            .map_err(|error| failed(error.to_string()))?;
        connection
            .close()
            .map_err(|(_, error)| failed(error.to_string()))?;
        if folded == sqlite_base::write::Checkpoint::Busy {
            return Err(failed(String::from(
                "another connection kept frames in the log",
            )));
        }
        let wal = side_file(&path, "-wal");
        match std::fs::metadata(&wal) {
            Ok(found) if found.len() > 0 => Err(failed(format!(
                "{} still holds {} bytes after the close",
                wal.display(),
                found.len()
            ))),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(failed(format!("{}: {error}", wal.display()))),
        }
    }

    /// Open the record under the state root to read and nothing else, for a command line that
    /// holds the lock of the state root and reads the ledger as the start reads it: `tadoru zone
    /// export` and `tadoru zone witness list` with the server stopped.
    ///
    /// The connection opens the file to read alone, with `query_only`, and runs no migration, so
    /// every write of this store fails. It is not `immutable`, so it reads a row that stands only in
    /// the `-wal`. Beside a file in write-ahead logging, SQLite can make an empty `-wal` and a
    /// `-shm`, or build the `-shm` of a log whose index is gone, and leave them. The file and its
    /// `-wal` keep each byte. A `-wal` or a `-shm` that is no regular file, or that has a second
    /// name, refuses before SQLite opens the file, so the read writes nothing outside the root. Where SQLite reads the file only after the recovery of a writer, such
    /// as a log with no index in a directory where it cannot make one, the open refuses and says to
    /// start the server once.
    ///
    /// The store reads in one read transaction, which it holds for its whole life. So it sees the
    /// ledger as of its open, whatever a writer commits meanwhile, and its reads agree with each
    /// other. A missing database is refused. The schema must be the newest of this build, because
    /// the reads of the ledger name every table of it, and it passes the check of the open of a
    /// writer, in that snapshot, so a ledger that a start refuses is no read here either.
    pub fn open_read_only(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        readable(&path)?;
        sides_plain(&path)?;
        let failed = |error: rusqlite::Error| read_alone_failed(&path, &error);
        #[cfg_attr(
            not(any(test, all(debug_assertions, feature = "test-support"))),
            allow(unused_mut)
        )]
        let mut connection = Connection::open_with_flags(
            format!("file:{}?mode=ro", uri_path(&crate::open::resolved(&path)?)),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_URI
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(failed)?;
        connection
            .pragma_update(None, "query_only", "ON")
            .and_then(|()| connection.busy_timeout(READ_WAIT))
            .map_err(failed)?;
        // The first read after the begin takes the snapshot that every later read of the store
        // shares.
        connection.execute_batch("BEGIN").map_err(failed)?;
        let found: Option<u32> = connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(failed)?;
        let found = found.unwrap_or(0);
        let known = MIGRATIONS.iter().map(|m| m.version).max().unwrap_or(0);
        if found > known {
            return Err(StoreError::SchemaFromTheFuture { path, found, known });
        }
        if found < known {
            return Err(StoreError::Unopenable {
                path,
                problem: format!(
                    "is at schema version {found}, older than version {known} of this build, \
                     whose ledger this reads. Restart the server with this build, which brings \
                     it forward"
                ),
            });
        }
        // The ledger as the start holds it, in the snapshot of the reads: a ledger that the start
        // refuses gives no read here either.
        check::check(&connection)?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        test_hooks::opened(&mut connection, &path, false)?;
        Ok(Self {
            connection: PartLock::new(Part::Control, connection),
            path,
        })
    }

    /// The connection, for a test that has to write a row this API cannot.
    ///
    /// Recovery has to cope with rows an earlier version or an interrupted run
    /// left behind, and the only way to test that is to write one.
    ///
    /// A test can hold it beside the connection of another store of the same part, such as a
    /// second connection of the file that watches the writer lock, so it takes the mutex by the
    /// way in of a copy. A second take of the same store still panics.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn lock_for_tests(&self) -> impl std::ops::DerefMut<Target = Connection> + '_ {
        self.connection.take_beside_a_copy()
    }

    /// Stage `id` with `generation` whatever its record holds, for a test that forges a record.
    /// [`ControlStore::stage`] writes a record once, and nothing else in the server writes one.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn stage_again_for_tests(&self, id: &CommandId, generation: &[u8]) {
        let _ = self.lock().execute(
            "UPDATE commands SET state = ?2, generation = ?3 WHERE id = ?1",
            params![id.as_str(), CommandState::Staged.label(), generation],
        );
    }

    /// Fail the next [`ControlStore::close`] on this thread before its checkpoint, as a checkpoint
    /// that fails does, for a test of a restore that must then refuse before its mark.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fail_next_close_for_tests() {
        FAIL_NEXT_CLOSE.with(|fail| fail.set(true));
    }

    /// A build without debug assertions holds neither hook above. Twins of their names make such a
    /// build fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn lock_for_tests(&self) {}

    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn stage_again_for_tests(&self) {}

    /// The connection, for a read. A write goes through [`ControlStore::queued`].
    fn lock(&self) -> Taken<'_> {
        self.connection.take()
    }

    /// Record a command and allocate its revision, in one transaction, as
    /// [`ControlStore::record_attempt`] does with [`Again::Never`]: a repeated identifier returns
    /// what its newest attempt recorded, without writing anything.
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(
    ///     ledger: &state::ControlStore,
    ///     id: &tadoru_core::CommandId,
    ///     origin: &tadoru_core::ChangeOrigin,
    /// ) {
    ///     let _ = ledger.record(id, origin, "a change", 1_000_i64);
    /// }
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// fn takes(
    ///     ledger: &state::ControlStore,
    ///     id: &tadoru_core::CommandId,
    ///     origin: &tadoru_core::ChangeOrigin,
    /// ) {
    ///     let at = tadoru_core::UnixSeconds::new(1_000);
    ///     let _ = ledger.record(id, origin, "a change", at);
    /// }
    /// ```
    pub fn record(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        now: UnixSeconds,
    ) -> Result<Outcome, StoreError> {
        Ok(
            match self.record_attempt(id, origin, summary, Again::Never, now)? {
                Outcome::Recorded(attempt) => Outcome::Recorded(attempt.revision),
                Outcome::AlreadyRecorded(recorded) => Outcome::AlreadyRecorded(recorded),
            },
        )
    }

    /// Record a command and allocate its revision, in one transaction.
    ///
    /// These two commit together, and this is the only place in the write path
    /// where the word belongs: staging a directory and moving a pointer are
    /// other durability domains and cannot join them.
    ///
    /// A repeated identifier returns what was recorded the first time, without writing anything.
    /// That is what makes a retry after a timeout safe. The row that answers is the newest attempt
    /// of the identifier, and where it was refused, `again` can ask for a new attempt, recorded as
    /// `<id>#<revision>` ([`ControlStore::answer_of`]). The lookup and the write are one
    /// transaction, so nothing comes between them, from any process.
    pub fn record_attempt(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        again: Again,
        now: UnixSeconds,
    ) -> Result<Outcome<Attempt>, StoreError> {
        not_a_record_change(id)?;
        // `#` is kept for the names of attempts, so a name that holds one cannot be chosen: it
        // could read as an attempt of another command.
        if id.as_str().contains('#') {
            return Err(StoreError::refused(&format!(
                "command {id} holds `#`, which is kept for the names of attempts"
            )));
        }
        // `BEGIN IMMEDIATE`, because this reads the highest revision and then writes a
        // row against it. A deferred transaction takes the write lock at the insert, and
        // SQLite refuses that at once when another connection committed since the read.
        // The wait of a busy handler does not apply to that refusal, so a backup
        // opening the databases beside this made a change fail with `database is locked`.
        // Taking the write lock first is the same rule the account writes follow.
        // Found by a test that ran a change and a backup together.
        self.queued(Length::Short, |transaction| {
            if let Some(existing) = answer_of(transaction, id, again)? {
                return Ok(Outcome::AlreadyRecorded(existing));
            }

            // The next number, from the table itself rather than a counter that
            // could disagree with it. A number is skipped when a command is
            // discarded, which costs nothing: revisions are identifiers, not a
            // count of anything.
            let revision = next_of(transaction)?;
            let name = match newest_of(transaction, id)? {
                None => id.clone(),
                Some(_) => id.attempt(Revision::new(revision)).ok_or_else(|| {
                    StoreError::refused(&format!(
                        "command {id} has a name too long to take another attempt"
                    ))
                })?,
            };

            transaction
                .execute(
                    "INSERT INTO commands
                   (id, revision, origin, actor, summary, state, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        name.as_str(),
                        revision,
                        origin.label(),
                        origin.actor().map(|actor| truncated(actor, MAX_TEXT)),
                        truncated(summary, MAX_TEXT),
                        CommandState::Received.label(),
                        now.value(),
                    ],
                )
                .map_err(|error| StoreError::failed("recording a command", &error))?;

            Ok(Outcome::Recorded(Attempt {
                id: name,
                revision: Revision::new(revision),
            }))
        })
    }

    /// The newest attempt of `id`: the row of `id`, or of an attempt of it
    /// ([`CommandId::attempt`]), with the highest revision. `None` where the ledger holds neither.
    /// A repeat answers with it.
    pub fn newest_attempt(&self, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
        self.reading(|connection| newest_of(connection, id))
    }

    /// The row that answers a repeat of `id` under `again`, as [`ControlStore::record_attempt`]
    /// decides it and writing nothing: the newest attempt, or `None` where the ledger holds no row
    /// of `id` or where a new attempt would be judged. For a check that answers as its save would.
    pub fn answer_of(&self, id: &CommandId, again: Again) -> Result<Option<Recorded>, StoreError> {
        self.reading(|connection| answer_of(connection, id, again))
    }

    /// Run `read` in one read transaction, a deferred one. A lookup of attempts reads the names and
    /// states first and then the newest row in full, two queries, and another connection, such as
    /// an offline command line or a restore, could add a row between them: the answer would pair a
    /// row with a ledger that has moved on. One transaction reads one snapshot. Inside
    /// [`ControlStore::record_attempt`] the same reads run in its `BEGIN IMMEDIATE`.
    fn reading<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .savepoint()
            .map_err(|error| StoreError::failed("beginning a read", &error))?;
        let found = read(&transaction)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("ending a read", &error))?;
        Ok(found)
    }

    /// The revision that the next [`ControlStore::record`] gives, read with the same query and
    /// written nowhere. For a dry run, which judges a change as the number that its save gets.
    pub fn next_revision(&self) -> Result<Revision, StoreError> {
        next_of(&self.lock()).map(Revision::new)
    }

    /// Record a command that makes no revision, at `received`: a change of the records of a zone,
    /// such as an RFC 2136 update, which writes the journal of its zone and makes no generation.
    /// So the revisions count changes of the configuration alone, and a DHCP
    /// server that renews every few seconds does not move them.
    ///
    /// A repeated identifier writes nothing and answers with what happened the first time, as
    /// [`ControlStore::record`] does. That row can hold a revision, where the identifier names a
    /// change of the configuration, and the caller refuses it.
    ///
    /// `zones` are the zones whose journals the command writes. They land in the transaction of
    /// the row. An empty list, or an empty name, is refused before anything is written.
    pub fn record_without_revision(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        zones: &[&str],
        now: UnixSeconds,
    ) -> Result<Outcome<()>, StoreError> {
        // An ACME record goes through record_acme, with its entry: the prune of the ledger trusts
        // that a row of origin `acme` has one. The match names every origin, so a new one does not
        // compile until it is placed.
        match origin {
            ChangeOrigin::Acme { .. } => {
                return Err(StoreError::refused(
                    &"an ACME record is recorded with its entry, through record_acme",
                ));
            }
            ChangeOrigin::Api { .. }
            | ChangeOrigin::Filesystem
            | ChangeOrigin::Cluster { .. }
            | ChangeOrigin::DynamicUpdate { .. }
            | ChangeOrigin::Witness { .. }
            | ChangeOrigin::Expiry { .. } => {}
        }
        self.record_change(id, origin, summary, zones, None, now)
    }

    /// Record the command of the record of an ACME challenge, as
    /// [`ControlStore::record_without_revision`] records a change of the zone of `record`, with its
    /// entry and the record in words in the same transaction. The entry of an add is
    /// held. A repeated identifier writes nothing and answers with its row.
    pub fn record_acme(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        entry: &AcmeEntry,
        record: &AcmeTxt,
        now: UnixSeconds,
    ) -> Result<Outcome<()>, StoreError> {
        // The origin of an ACME record alone, so a row with an entry is a row of origin `acme`.
        if !matches!(origin, ChangeOrigin::Acme { .. }) {
            return Err(StoreError::refused(
                &"the record of an ACME challenge takes the origin of ACME",
            ));
        }
        let zone = record.zone.as_str();
        self.record_change(id, origin, summary, &[zone], Some((entry, record)), now)
    }

    /// Each add of an ACME record that is held, in the order of its row, whatever its state: a
    /// record that can stand in its zone until a removal of it settles. An add at
    /// `received` can stand after the recovery of the next start. The record in words is `None`
    /// for a row from before migration 8.
    pub fn held_adds(&self) -> Result<Vec<HeldAdd>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT a.command, a.zone, a.owner, a.value, c.state
                 FROM acme_records a JOIN commands c ON c.id = a.command
                 WHERE a.action = 'add' AND a.held = 1
                 ORDER BY c.received_at, c.id",
            )
            .map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
        let mut held = Vec::new();
        for row in rows {
            let (id, zone, owner, value, state) =
                row.map_err(|error| StoreError::failed("reading the held ACME records", &error))?;
            // Migration 8 leaves all three empty in an older row. One or two empty is damage.
            let record = match (zone, owner, value) {
                (Some(zone), Some(owner), Some(value)) => Some(AcmeTxt { zone, owner, value }),
                (None, None, None) => None,
                _ => {
                    return Err(StoreError::unreadable(
                        "acme_records",
                        id,
                        "a part of its record in words and not the rest",
                    ));
                }
            };
            let state = CommandState::from_label(&state)
                .ok_or_else(|| StoreError::unreadable("commands", id.as_str(), "a state"))?;
            let id = CommandId::new(&id)
                .ok_or_else(|| StoreError::unreadable("acme_records", "", "an empty id"))?;
            held.push(HeldAdd { id, state, record });
        }
        Ok(held)
    }

    /// The transaction of [`ControlStore::record_without_revision`], with the entry of an ACME
    /// record where there is one.
    fn record_change(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        zones: &[&str],
        entry: Option<(&AcmeEntry, &AcmeTxt)>,
        now: UnixSeconds,
    ) -> Result<Outcome<()>, StoreError> {
        if zones.is_empty() || zones.iter().any(|zone| zone.is_empty()) {
            return Err(StoreError::refused(
                &"a command without a revision names the zones it writes to",
            ));
        }
        not_a_record_change(id)?;
        // `BEGIN IMMEDIATE` for the reason `record` gives: a read, then a write against it.
        self.queued(Length::Short, |transaction| {
            if let Some(existing) = read_one(transaction, id)? {
                return Ok(Outcome::AlreadyRecorded(existing));
            }
            transaction
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id.as_str(),
                        origin.label(),
                        origin.actor().map(|actor| truncated(actor, MAX_TEXT)),
                        truncated(summary, MAX_TEXT),
                        CommandState::Received.label(),
                        now.value(),
                    ],
                )
                .map_err(|error| StoreError::failed("recording a command", &error))?;
            for zone in zones {
                transaction
                    .execute(
                        "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)
                     ON CONFLICT (command, zone) DO NOTHING",
                        params![id.as_str(), zone],
                    )
                    .map_err(|error| {
                        StoreError::failed("recording the zones of a command", &error)
                    })?;
            }
            if let Some((entry, record)) = entry {
                let (action, removes) = match &entry.action {
                    AcmeAction::Add => ("add", None),
                    AcmeAction::Remove { add } => ("remove", Some(add.as_str())),
                };
                transaction
                    .execute(
                        "INSERT INTO acme_records
                       (command, action, digest, removes, held, zone, owner, value)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            id.as_str(),
                            action,
                            entry.digest.as_slice(),
                            removes,
                            removes.is_none(),
                            truncated(&record.zone, MAX_TEXT),
                            truncated(&record.owner, MAX_TEXT),
                            truncated(&record.value, MAX_TEXT),
                        ],
                    )
                    .map_err(|error| StoreError::failed("recording an ACME record", &error))?;
            }
            Ok(Outcome::Recorded(()))
        })
    }

    /// The entry of the ACME record of command `id`, and whether it is held, or `None` where the
    /// command is of another kind or the ledger holds no row of it.
    pub fn acme_entry(&self, id: &CommandId) -> Result<Option<(AcmeEntry, bool)>, StoreError> {
        let raw: Option<(String, Vec<u8>, Option<String>, bool)> = self
            .lock()
            .query_row(
                "SELECT action, digest, removes, held FROM acme_records WHERE command = ?1",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading an ACME record", &error))?;
        let Some((action, digest, removes, held)) = raw else {
            return Ok(None);
        };
        Ok(Some((acme_entry_of(id, &action, digest, removes)?, held)))
    }

    /// The row of command `id` and the entry of its ACME record, in one read, or `None` where the
    /// ledger holds no row of it. The entry is `None` for a command of another kind.
    pub fn acme_row(
        &self,
        id: &CommandId,
    ) -> Result<Option<(Recorded, Option<AcmeEntry>)>, StoreError> {
        let connection = self.lock();
        let found = connection
            .query_row(
                "SELECT c.id, c.revision, c.origin, c.actor, c.summary, c.state, c.problem,
                        c.generation, c.received_at, c.finished_at,
                        a.action, a.digest, a.removes
                 FROM commands c LEFT JOIN acme_records a ON a.command = c.id
                 WHERE c.id = ?1",
                params![id.as_str()],
                |row| {
                    let raw: Option<(String, Vec<u8>, Option<String>)> =
                        match row.get::<_, Option<String>>(10)? {
                            Some(action) => Some((action, row.get(11)?, row.get(12)?)),
                            None => None,
                        };
                    Ok((row_to_recorded(row)?, raw))
                },
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a command", &error))?;
        let Some((recorded, raw)) = found else {
            return Ok(None);
        };
        let entry = raw
            .map(|(action, digest, removes)| acme_entry_of(id, &action, digest, removes))
            .transpose()?;
        Ok(Some((recorded?, entry)))
    }

    /// Fail the removal `id` with `problem`, as [`ControlStore::set_state`] does, and let its add
    /// go in the same transaction: a removal refused for good settles, and its record has no line
    /// left to remove it. An add of another digest stays held. A command that is no
    /// removal fails alone.
    pub fn fail_releasing(
        &self,
        id: &CommandId,
        problem: &str,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.fail_letting_go(
            id,
            problem,
            now,
            "UPDATE acme_records SET held = 0
             WHERE action = 'add'
               AND command = (SELECT removes FROM acme_records
                               WHERE command = ?1 AND action = 'remove')
               AND digest = (SELECT digest FROM acme_records WHERE command = ?1)",
        )
    }

    /// Fail the command `id` with `problem`, as [`ControlStore::set_state`] does, where it is known
    /// to have written no transaction: refused before its append, or discarded by the recovery
    /// because no journal holds it. An add lets itself go in the same transaction, because its
    /// record never stood. A command of another kind fails alone.
    pub fn fail_unwritten(
        &self,
        id: &CommandId,
        problem: &str,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.fail_letting_go(
            id,
            problem,
            now,
            "UPDATE acme_records SET held = 0 WHERE command = ?1 AND action = 'add'",
        )
    }

    /// Fail `id` and run `release`, which names it as `?1`, in one transaction.
    fn fail_letting_go(
        &self,
        id: &CommandId,
        problem: &str,
        now: UnixSeconds,
        release: &str,
    ) -> Result<(), StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("failing a removal", &error);
        self.queued(Length::Short, |transaction| {
            let changed = transaction
                .execute(
                    // The stamp of the prune goes with every write of a state, so a terminal state
                    // written again is stamped again after its commit.
                    "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4, \
                 kept_from = NULL WHERE id = ?1",
                    params![
                        id.as_str(),
                        CommandState::Failed.label(),
                        truncated(problem, MAX_TEXT),
                        now.value()
                    ],
                )
                .map_err(failed)?;
            if changed == 0 {
                return Err(StoreError::unreadable(
                    "commands",
                    id.as_str(),
                    "no such command, so its state cannot be moved",
                ));
            }
            transaction
                .execute(release, params![id.as_str()])
                .map_err(failed)?;
            Ok(())
        })
    }

    /// Mark a command staged, with what was staged.
    ///
    /// The bytes are whatever the applier needs to activate this afterwards,
    /// and they are written in the same statement as the state. A restart that
    /// found `staged` without them could not finish the command, which is the
    /// one thing that state promises.
    ///
    /// Once, and only from `received`: a command whose record is written already is refused, and
    /// its record stays, and so is a command that is refused or finished. The entity tag of a read
    /// names the record of its revision, and a check of a tag rests on the record not changing
    /// while the server runs. Review found the update unbounded, and then a refused command that
    /// could still be staged.
    pub fn stage(&self, id: &CommandId, generation: &[u8]) -> Result<(), StoreError> {
        if generation.len() > MAX_GENERATION_BYTES {
            return Err(StoreError::Failed {
                operation: "staging a command",
                problem: format!(
                    "what was staged is {} bytes, over the {MAX_GENERATION_BYTES} allowed",
                    generation.len()
                ),
            });
        }
        let changed = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "UPDATE commands SET state = ?2, generation = ?3 \
                     WHERE id = ?1 AND state = ?4 AND generation IS NULL",
                    params![
                        id.as_str(),
                        CommandState::Staged.label(),
                        generation,
                        CommandState::Received.label()
                    ],
                )
                .map_err(|error| StoreError::failed("staging a command", &error))
        })?;
        match changed {
            1 => Ok(()),
            _ => Err(StoreError::unreadable(
                "commands",
                id.as_str(),
                "no such command at received, or its record is written already, and a record is \
                 written once, from received",
            )),
        }
    }

    /// Write down what command `id` changed, by file and by setting: the text that `config` makes
    /// of it, kept opaque here.
    ///
    /// Once, and only while the command is at `received`: the save writes it between the set of
    /// files and its checks, so a refusal keeps it, and nothing rewrites what a revision changed
    /// afterwards. A text over [`MAX_CHANGES_BYTES`] is refused, and so is the id of a record
    /// change, whose row the triggers of `record_changes` hold.
    pub fn set_changes(&self, id: &CommandId, text: &str) -> Result<(), StoreError> {
        not_a_record_change(id)?;
        if text.len() > MAX_CHANGES_BYTES {
            return Err(StoreError::Failed {
                operation: "writing down what a command changed",
                problem: format!(
                    "the text is {} bytes, over the {MAX_CHANGES_BYTES} allowed",
                    text.len()
                ),
            });
        }
        let changed = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "UPDATE commands SET changes = ?2 \
                     WHERE id = ?1 AND state = ?3 AND changes IS NULL",
                    params![id.as_str(), text, CommandState::Received.label()],
                )
                .map_err(|error| StoreError::failed("writing down what a command changed", &error))
        })?;
        match changed {
            1 => Ok(()),
            _ => Err(StoreError::unreadable(
                "commands",
                id.as_str(),
                "no such command at received, or what it changed is written already, and that is \
                 written once, from received",
            )),
        }
    }

    /// Move a command to a state that is not `staged`.
    ///
    /// `problem` belongs with [`CommandState::Failed`] and is what the audit
    /// row shows. A refusal is written down like a success, because a log that
    /// holds only what worked cannot answer "why did my change not happen".
    ///
    /// `staged` goes through [`ControlStore::stage`], which also records what
    /// was staged. One state, one way to write it.
    pub fn set_state(
        &self,
        id: &CommandId,
        state: CommandState,
        problem: Option<&str>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if state == CommandState::Staged {
            return Err(StoreError::Failed {
                operation: "setting a command's state",
                problem: "staged is written by `stage`, which also records what was staged"
                    .to_string(),
            });
        }
        let problem = problem.map(|text| truncated(text, MAX_TEXT));
        let finished = (!state.needs_recovery()).then_some(now.value());
        self.update(
            id,
            // The stamp of the prune goes with every write of a state, so a terminal state
            // written again is stamped again after its commit.
            "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4, \
             kept_from = NULL WHERE id = ?1",
            params![id.as_str(), state.label(), problem, finished],
        )
    }

    /// Run an update that must match exactly one command.
    fn update(
        &self,
        id: &CommandId,
        sql: &str,
        parameters: impl rusqlite::Params,
    ) -> Result<(), StoreError> {
        let changed = self.queued(Length::Short, |transaction| {
            transaction
                .execute(sql, parameters)
                .map_err(|error| StoreError::failed("updating a command", &error))
        })?;
        if changed == 0 {
            return Err(StoreError::unreadable(
                "commands",
                id.as_str(),
                "no such command, so its state cannot be moved",
            ));
        }
        Ok(())
    }

    /// Finish a command that wrote to journals: its state, and the place of each of its
    /// transactions, in one transaction of the ledger. This is step 4 of an update, after the
    /// journal is synced. A crash leaves the
    /// state and the places it is given together or neither. A command that is finished already is
    /// an error, and so is a place that another command holds. The highest sequence of each journal
    /// moves up with it and never down.
    pub fn finish_in_journals(
        &self,
        id: &CommandId,
        state: CommandState,
        problem: Option<&str>,
        now: UnixSeconds,
        places: &[JournalPlace],
    ) -> Result<(), StoreError> {
        if state.needs_recovery() {
            return Err(StoreError::Failed {
                operation: "finishing a command in its journals",
                problem: format!("{} is not a state a command finishes in", state.label()),
            });
        }
        let rows: Vec<([u8; 16], i64)> = places
            .iter()
            .map(|place| place.row())
            .collect::<Result<_, _>>()?;
        let problem = problem.map(|text| truncated(text, MAX_TEXT));
        let failed = |error: rusqlite::Error| {
            StoreError::failed("finishing a command in its journals", &error)
        };
        self.queued(Length::Short, |transaction| {
        // Finished once, judged by the state as the rest of the ledger judges it: a second finish
        // could give a command another outcome, or places that its journal never held. Review
        // found it.
        let found: Option<String> = transaction
            .query_row(
                "SELECT state FROM commands WHERE id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        let unfinished = [CommandState::Received.label(), CommandState::Staged.label()];
        match found {
            None => {
                return Err(StoreError::unreadable(
                    "commands",
                    id.as_str(),
                    "no such command, so it cannot be finished",
                ));
            }
            Some(found) if !unfinished.contains(&found.as_str()) => {
                return Err(StoreError::Failed {
                    operation: "finishing a command in its journals",
                    problem: format!("command {} is {found} already", id.as_str()),
                });
            }
            Some(_) => {}
        }
        transaction
            .execute(
                // The stamp of the prune goes with every write of a state, so a terminal state
                // written again is stamped again after its commit.
                "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4, \
                 kept_from = NULL WHERE id = ?1",
                params![id.as_str(), state.label(), problem, now.value()],
            )
            .map_err(failed)?;
        for (journal, sequence) in rows {
            let holder: Option<String> = transaction
                .query_row(
                    "SELECT command FROM journal_places WHERE journal = ?1 AND sequence = ?2",
                    params![journal.as_slice(), sequence],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failed)?;
            match holder {
                Some(holder) if holder == id.as_str() => continue,
                Some(holder) => {
                    return Err(StoreError::PlaceHeld {
                        journal: hex(&journal),
                        sequence,
                        holder,
                    });
                }
                None => {}
            }
            transaction
                .execute(
                    "INSERT INTO journal_places (command, journal, sequence) VALUES (?1, ?2, ?3)",
                    params![id.as_str(), journal.as_slice(), sequence],
                )
                .map_err(failed)?;
            transaction
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                    params![journal.as_slice(), sequence],
                )
                .map_err(failed)?;
        }
        Ok(())
        })
    }

    /// Raise the highest sequence of the journal of `place` to its sequence, alone, in a
    /// transaction of its own. The command applier writes it where `finish_in_journals` did not
    /// take the outcome of an update that is synced and served. So the ledger still witnesses that
    /// an answer depended on that transaction, and a start reads a short tail at it as lost rather
    /// than as a torn append to cut.
    pub fn record_highest(&self, place: JournalPlace) -> Result<(), StoreError> {
        let (journal, sequence) = place.row()?;
        self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                    params![journal.as_slice(), sequence],
                )
                .map(|_| ())
                .map_err(|error| {
                    StoreError::failed("recording the highest sequence of a journal", &error)
                })
        })
    }

    /// The places that a command recorded in journals, by journal and sequence.
    pub fn places_of(&self, id: &CommandId) -> Result<Vec<JournalPlace>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT journal, sequence FROM journal_places WHERE command = ?1
                 ORDER BY journal, sequence",
            )
            .map_err(|error| StoreError::failed("reading the places of a command", &error))?;
        let rows = statement
            .query_map(params![id.as_str()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(|error| StoreError::failed("reading the places of a command", &error))?;
        rows.map(|row| {
            let (journal, sequence) =
                row.map_err(|error| StoreError::failed("reading the places of a command", &error))?;
            JournalPlace::from_row(&journal, sequence)
        })
        .collect()
    }

    /// The highest sequence that any command recorded in `journal`, or that the applier recorded as
    /// the witness of an update whose outcome the ledger did not take
    /// ([`ControlStore::record_highest`]), or `None` where none did. It stays when the rows of old
    /// commands go. The start reads it to tell a torn append from one that an answer depended on.
    pub fn highest_sequence(&self, journal: [u8; 16]) -> Result<Option<u64>, StoreError> {
        let highest: Option<i64> = self
            .lock()
            .query_row(
                "SELECT sequence FROM journal_highest WHERE journal = ?1",
                params![journal.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| {
                StoreError::failed("reading the highest sequence of a journal", &error)
            })?;
        highest
            .map(|sequence| {
                u64::try_from(sequence).map_err(|_| {
                    StoreError::unreadable("journal_highest", "a journal", "a negative sequence")
                })
            })
            .transpose()
    }

    /// The revision that was served when the command applier made `journal`, or `None` where
    /// nothing is recorded: a journal this ledger did not see made, or one made before the record
    /// existed.
    pub fn first_revision(&self, journal: [u8; 16]) -> Result<Option<Revision>, StoreError> {
        let revision: Option<i64> = self
            .lock()
            .query_row(
                "SELECT revision FROM journal_first_revision WHERE journal = ?1",
                params![journal.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| {
                StoreError::failed("reading the first revision of a journal", &error)
            })?;
        revision
            .map(|revision| {
                u64::try_from(revision).map(Revision::new).map_err(|_| {
                    StoreError::unreadable(
                        "journal_first_revision",
                        "a journal",
                        "a negative revision",
                    )
                })
            })
            .transpose()
    }

    /// The zones whose journals a command writes, in name order. Empty for a command that makes
    /// a revision, and for a command recorded before migration 5.
    pub fn zones_of(&self, id: &CommandId) -> Result<Vec<String>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare("SELECT zone FROM command_zones WHERE command = ?1 ORDER BY zone")
            .map_err(|error| StoreError::failed("reading the zones of a command", &error))?;
        let rows = statement
            .query_map(params![id.as_str()], |row| row.get(0))
            .map_err(|error| StoreError::failed("reading the zones of a command", &error))?;
        rows.collect::<rusqlite::Result<Vec<String>>>()
            .map_err(|error| StoreError::failed("reading the zones of a command", &error))
    }

    /// The zones that the ledger records a journal of, in name order and once each. A row from
    /// before migration 5 names no zone, so it gives none.
    pub fn zones_with_journals(&self) -> Result<Vec<String>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare("SELECT DISTINCT zone FROM journals WHERE zone IS NOT NULL ORDER BY zone")
            .map_err(|error| StoreError::failed("reading the zones of the journals", &error))?;
        let rows = statement
            .query_map([], |row| row.get(0))
            .map_err(|error| StoreError::failed("reading the zones of the journals", &error))?;
        rows.collect::<rusqlite::Result<Vec<String>>>()
            .map_err(|error| StoreError::failed("reading the zones of the journals", &error))
    }

    /// Record a journal of the command applier, not yet in place. The row holds its zone and the
    /// base and checksum of its header. The first revision is the revision served. A
    /// journal that this records has both rows, because they land in one transaction. An id that
    /// `journals` holds is refused, because an id names one journal. A revision of 0 or past
    /// `i64::MAX` is refused too.
    ///
    /// A journal is recorded after its new file is written and before the move into place. The
    /// caller records it in place after the move, with `record_in_place`.
    pub fn record_journal(
        &self,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        first_revision: Revision,
    ) -> Result<(), StoreError> {
        let revision = first_revision_row(first_revision.value())?;
        self.queued(Length::Short, |transaction| {
            insert_journal(
                transaction,
                journal,
                (zone, base, base_checksum),
                false,
                None,
            )?;
            insert_first_revision(transaction, journal, revision)
        })
    }

    /// Record a journal that a cut or a remake makes, with its first revision and its link, in
    /// one transaction. The journal is not in place yet. The link goes out of the
    /// journal that `replacement` names and into `journal`.
    ///
    /// The ledger refuses a link out of a journal that already has one, and a link into a journal
    /// that it recorded before. It refuses a link between journals of two zones, and a link of a
    /// journal to itself or to the id of zeros. A remake keeps no frame, so a remake with a base or
    /// a checksum is refused. A cut keeps the header base of the file of the journal it replaces,
    /// which is at or above the base that the ledger records for that journal. So a cut
    /// below the recorded base, one at that base with another checksum, and a point below its base
    /// are refused. A cut above it is of a file that a prune raised, with a crash before the
    /// ledger took the new base, and it raises the row of the journal it replaces to its base in
    /// the same transaction.
    ///
    /// Where the journal replaced has a row that names no zone, the row takes `zone`. The writer
    /// reads the zone of such a journal from the header of its file first, and refuses a link
    /// where it differs, because only the writer can read the file. Where the journal replaced has
    /// no row, only the link names it.
    ///
    /// `freeze_read` says what the writer read of the journal that it replaces. The row
    /// keeps it for good.
    #[allow(clippy::too_many_arguments)]
    pub fn record_replacement(
        &self,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        first_revision: Revision,
        replacement: Replacement,
        freeze_read: FreezeRead,
    ) -> Result<(), StoreError> {
        self.replace(
            None,
            journal,
            (zone, base, base_checksum),
            first_revision,
            replacement,
            freeze_read,
        )
    }

    /// Record a journal that a journal command makes, as [`ControlStore::record_replacement`]
    /// does, with the audit row of `command` in the same transaction, so only the run
    /// that records the journal writes it. The row is `activated`, so it waits for nothing, and it
    /// names `zone`, as the row of an update does. An identifier that the ledger holds already, and
    /// the origin of a dynamic update, which the audit leaves out and the prune of old rows takes,
    /// are refused with nothing written.
    #[allow(clippy::too_many_arguments)]
    pub fn record_journal_command(
        &self,
        command: &JournalCommand<'_>,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        first_revision: Revision,
        replacement: Replacement,
        freeze_read: FreezeRead,
    ) -> Result<(), StoreError> {
        self.replace(
            Some(command),
            journal,
            (zone, base, base_checksum),
            first_revision,
            replacement,
            freeze_read,
        )
    }

    /// The transaction of [`ControlStore::record_replacement`], with the audit row of `command`
    /// where there is one.
    fn replace(
        &self,
        command: Option<&JournalCommand<'_>>,
        journal: [u8; 16],
        (zone, base, base_checksum): (&str, u64, [u8; 32]),
        first_revision: Revision,
        replacement: Replacement,
        freeze_read: FreezeRead,
    ) -> Result<(), StoreError> {
        if let Some(command) = command {
            not_a_record_change(command.id)?;
        }
        let revision = first_revision_row(first_revision.value())?;
        let (remake, link) = match replacement {
            Replacement::Cut { from, at } => {
                if at < base {
                    return Err(StoreError::refused(
                        &"a cut point below the base of the cut",
                    ));
                }
                let at = i64::try_from(at)
                    .map_err(|_| StoreError::refused(&"a cut point past what the ledger holds"))?;
                (false, Some((from, at)))
            }
            Replacement::Remake { from } => {
                if base != 0 || base_checksum != [0; 32] {
                    return Err(StoreError::refused(
                        &"a remake keeps no frame, so its base is 0 with a checksum of zeros",
                    ));
                }
                (true, from.map(|from| (from, 0)))
            }
        };
        if let Some((from, _)) = link.filter(|(from, _)| *from == journal || *from == [0; 16]) {
            return Err(StoreError::refused(&format!(
                "journal {} cannot replace journal {}",
                hex(&journal),
                hex(&from)
            )));
        }
        // An update and an ACME record are commands of their own, whose ids are random and which
        // the prune of the ledger deletes by their origin. A move of the serial witness and an
        // expiry sweep are writers of the server, and no command of an operator. The match names
        // every origin, so a new one does not compile until it is placed.
        match command.map(|command| command.origin) {
            Some(
                ChangeOrigin::DynamicUpdate { .. }
                | ChangeOrigin::Acme { .. }
                | ChangeOrigin::Witness { .. }
                | ChangeOrigin::Expiry { .. },
            ) => {
                return Err(StoreError::refused(
                    &"a journal command is no dynamic update, no ACME record, no move of the \
                      serial witness and no expiry sweep, which the server writes for itself",
                ));
            }
            Some(
                ChangeOrigin::Api { .. } | ChangeOrigin::Filesystem | ChangeOrigin::Cluster { .. },
            )
            | None => {}
        }
        self.queued(Length::Short, |transaction| {
            if let Some(command) = command
                && read_one(transaction, command.id)?.is_some()
            {
                return Err(StoreError::refused(&format!(
                    "command {} is recorded already",
                    command.id.as_str()
                )));
            }
            insert_journal(
                transaction,
                journal,
                (zone, base, base_checksum),
                remake,
                Some(freeze_read),
            )?;
            insert_first_revision(transaction, journal, revision)?;
            if let Some((from, point)) = link {
                let taken: bool = transaction
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM journal_links WHERE replaces = ?1)",
                        params![from.as_slice()],
                        |row| row.get(0),
                    )
                    .map_err(|error| {
                        StoreError::failed("reading the links of a journal", &error)
                    })?;
                if taken {
                    return Err(StoreError::refused(&format!(
                        "journal {} is replaced already",
                        hex(&from)
                    )));
                }
                let replaced: Option<(Option<String>, i64, Vec<u8>, bool)> = transaction
                .query_row(
                    "SELECT zone, base, base_checksum, in_place FROM journals WHERE journal = ?1",
                    params![from.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(|error| StoreError::failed("reading a journal", &error))?;
                if let Some((_, from_base, from_checksum, from_in_place)) = &replaced
                    && !remake
                {
                    match raised(*from_base, from_checksum, base, base_checksum) {
                        Raised::Same => {}
                        // A prune raises the base of a journal in place alone, so a higher base of
                        // one that never was in place is no file a prune wrote. Found by review.
                        Raised::Up(_) if !from_in_place => {
                            return Err(StoreError::refused(&format!(
                                "a cut keeps the header base of journal {}, and a prune raised no \
                             base of it, because it was never in place",
                                hex(&from)
                            )));
                        }
                        Raised::Up(base) => {
                            transaction
                                .execute(
                                    "UPDATE journals SET base = ?2, base_checksum = ?3
                                 WHERE journal = ?1",
                                    params![from.as_slice(), base, base_checksum.as_slice()],
                                )
                                .map_err(|error| StoreError::failed("raising a base", &error))?;
                        }
                        Raised::Refused => {
                            return Err(StoreError::refused(&format!(
                                "a cut keeps the header base of journal {}, at or above the base \
                             that the ledger records for it",
                                hex(&from)
                            )));
                        }
                    }
                }
                match replaced.map(|(zone, _, _, _)| zone) {
                    Some(Some(other)) if other != zone => {
                        return Err(StoreError::refused(&format!(
                            "a journal of zone {zone} cannot replace a journal of zone {other}"
                        )));
                    }
                    Some(None) => {
                        transaction
                            .execute(
                                "UPDATE journals SET zone = ?2 WHERE journal = ?1",
                                params![from.as_slice(), zone],
                            )
                            .map_err(|error| StoreError::failed("recording a zone", &error))?;
                    }
                    _ => {}
                }
                transaction
                    .execute(
                        "INSERT INTO journal_links (journal, remake, replaces, point)
                     VALUES (?1, ?2, ?3, ?4)",
                        params![journal.as_slice(), remake, from.as_slice(), point],
                    )
                    .map_err(|error| StoreError::failed("recording a link", &error))?;
            }
            if let Some(command) = command {
                transaction
                    .execute(
                        "INSERT INTO commands
                       (id, origin, actor, summary, state, received_at, finished_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                        params![
                            command.id.as_str(),
                            command.origin.label(),
                            command
                                .origin
                                .actor()
                                .map(|actor| truncated(actor, MAX_TEXT)),
                            truncated(command.summary, MAX_TEXT),
                            CommandState::Activated.label(),
                            command.now.value(),
                        ],
                    )
                    .map_err(|error| StoreError::failed("recording a command", &error))?;
                transaction
                    .execute(
                        "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                        params![command.id.as_str(), zone],
                    )
                    .map_err(|error| {
                        StoreError::failed("recording the zones of a command", &error)
                    })?;
            }
            Ok(())
        })
    }

    /// How `journal` replaced another, or `None` where it is no cut and no remake, or the ledger
    /// holds no row of it. A remake with no journal to replace reads as `Remake { from: None }`.
    pub fn replacement(&self, journal: [u8; 16]) -> Result<Option<Replacement>, StoreError> {
        let connection = self.lock();
        let link: Option<(Vec<u8>, bool, i64)> = connection
            .query_row(
                "SELECT replaces, remake, point FROM journal_links WHERE journal = ?1",
                params![journal.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a link", &error))?;
        let unreadable =
            |problem: &str| StoreError::unreadable("journal_links", hex(&journal), problem);
        if let Some((from, remake, point)) = link {
            let from = <[u8; 16]>::try_from(from).map_err(|_| unreadable("a bad journal id"))?;
            let at = u64::try_from(point).map_err(|_| unreadable("a negative point"))?;
            return Ok(Some(if remake {
                Replacement::Remake { from: Some(from) }
            } else {
                Replacement::Cut { from, at }
            }));
        }
        let remake: Option<bool> = connection
            .query_row(
                "SELECT remake FROM journals WHERE journal = ?1",
                params![journal.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a journal", &error))?;
        Ok((remake == Some(true)).then_some(Replacement::Remake { from: None }))
    }

    /// The journal that replaced `journal`, or `None` where none did.
    pub fn successor(&self, journal: [u8; 16]) -> Result<Option<[u8; 16]>, StoreError> {
        let next: Option<Vec<u8>> = self
            .lock()
            .query_row(
                "SELECT journal FROM journal_links WHERE replaces = ?1",
                params![journal.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a link", &error))?;
        next.map(|next| {
            <[u8; 16]>::try_from(next).map_err(|_| {
                StoreError::unreadable("journal_links", hex(&journal), "a bad journal id")
            })
        })
        .transpose()
    }

    /// Record `base` and `base_checksum` as the header base of `journal`, which a prune raised in
    /// its file. The file comes first, so the ledger records a base at or below the file
    /// at every step.
    ///
    /// The ledger refuses a journal that it does not record, or does not record in place, a journal
    /// that another replaces, a base below the one it records, and the base it records with
    /// another checksum, which is damage. The base it records, with its checksum, again is no
    /// change, as for a start that records the base of a file it read.
    ///
    /// The ledger cannot read the file, so it cannot tell a pair that the file holds from one it
    /// does not, such as a base past its end. The caller proves the pair: it reads the header of
    /// the current file again under the lock of the applier, and records what that header holds.
    /// Review found that a replaced journal, which stays in place, took a base too.
    pub fn record_pruned_base(
        &self,
        journal: [u8; 16],
        base: u64,
        base_checksum: [u8; 32],
    ) -> Result<(), StoreError> {
        self.queued(Length::Short, |transaction| {
        let recorded: Option<(i64, Vec<u8>, bool)> = transaction
            .query_row(
                "SELECT base, base_checksum, in_place FROM journals WHERE journal = ?1",
                params![journal.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a journal", &error))?;
        let Some((recorded, checksum, in_place)) = recorded else {
            return Err(StoreError::refused(&format!(
                "journal {} is not recorded",
                hex(&journal)
            )));
        };
        if !in_place {
            return Err(StoreError::refused(&format!(
                "journal {} is not recorded in place, so no prune reads it",
                hex(&journal)
            )));
        }
        let replaced: bool = transaction
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM journal_links WHERE replaces = ?1)",
                params![journal.as_slice()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the links of a journal", &error))?;
        if replaced {
            return Err(StoreError::refused(&format!(
                "journal {} is replaced, so it is no current journal for a prune",
                hex(&journal)
            )));
        }
        match raised(recorded, &checksum, base, base_checksum) {
            Raised::Same => Ok(()),
            Raised::Refused => Err(StoreError::refused(&format!(
                "journal {} has base {recorded} in the ledger, and a prune moves a base up alone, \
                 to a sequence with its own checksum",
                hex(&journal)
            ))),
            Raised::Up(base) => {
                transaction
                    .execute(
                        "UPDATE journals SET base = ?2, base_checksum = ?3 WHERE journal = ?1",
                        params![journal.as_slice(), base, base_checksum.as_slice()],
                    )
                    .map_err(|error| StoreError::failed("recording a pruned base", &error))?;
                Ok(())
            }
        }
        })
    }

    /// Record that the file of `journal` was put in place: the applier syncs it, then records it.
    /// A journal the ledger does not hold is refused, and a second call changes nothing.
    pub fn record_in_place(&self, journal: [u8; 16]) -> Result<(), StoreError> {
        let changed = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "UPDATE journals SET in_place = 1 WHERE journal = ?1",
                    params![journal.as_slice()],
                )
                .map_err(|error| StoreError::failed("recording a journal in place", &error))
        })?;
        if changed == 0 {
            return Err(StoreError::refused(&format!(
                "journal {} is not recorded",
                hex(&journal)
            )));
        }
        Ok(())
    }

    /// What the ledger holds of `journal`, or `None` where it holds no row.
    pub fn journal(&self, journal: [u8; 16]) -> Result<Option<JournalRow>, StoreError> {
        let raw = self
            .lock()
            .query_row(
                "SELECT zone, base, base_checksum, remake, in_place, freeze_read FROM journals
                 WHERE journal = ?1",
                params![journal.as_slice()],
                |row| {
                    Ok(RawJournal {
                        zone: row.get(0)?,
                        base: row.get(1)?,
                        base_checksum: row.get(2)?,
                        remake: row.get(3)?,
                        in_place: row.get(4)?,
                        freeze_read: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a journal", &error))?;
        raw.map(|raw| journal_row(&journal, raw)).transpose()
    }

    /// The journals that the chain of `zone` reads, in the order of recording: each
    /// journal of the zone, each journal that names no zone, each journal that `named` holds, and
    /// each journal of another zone that a link joins to one of those. `named` holds the journals
    /// that the header of the file of the zone names: its own, and the one it replaces. Each comes
    /// with its first revision and the journal it replaces.
    pub fn journals_of(
        &self,
        zone: &str,
        named: &[[u8; 16]],
    ) -> Result<Vec<ZoneJournal>, StoreError> {
        let connection = self.lock();
        let named_list: String = (0..named.len())
            .map(|at| format!(", ?{}", at + 2))
            .collect();
        let query = format!(
            "WITH own (journal) AS (
               SELECT journal FROM journals
               WHERE zone = ?1 OR zone IS NULL OR journal IN (NULL{named_list})
             )
                 SELECT j.journal, j.zone, j.base, j.base_checksum, j.remake, j.in_place,
                        f.revision, l.replaces, l.point, j.freeze_read
                 FROM journals j
                 LEFT JOIN journal_first_revision f ON f.journal = j.journal
                 LEFT JOIN journal_links l ON l.journal = j.journal
                 WHERE j.journal IN (SELECT journal FROM own)
                    OR j.journal IN (SELECT journal FROM journal_links
                                     WHERE replaces IN (SELECT journal FROM own))
                    OR j.journal IN (SELECT replaces FROM journal_links
                                     WHERE journal IN (SELECT journal FROM own))
                 ORDER BY j.recorded"
        );
        let mut statement = connection
            .prepare(&query)
            .map_err(|error| StoreError::failed("reading the journals of a zone", &error))?;
        let mut values: Vec<&dyn rusqlite::ToSql> = vec![&zone];
        values.extend(named.iter().map(|id| id as &dyn rusqlite::ToSql));
        let rows = statement
            .query_map(rusqlite::params_from_iter(values), |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    RawJournal {
                        zone: row.get(1)?,
                        base: row.get(2)?,
                        base_checksum: row.get(3)?,
                        remake: row.get(4)?,
                        in_place: row.get(5)?,
                        freeze_read: row.get(9)?,
                    },
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<Vec<u8>>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                ))
            })
            .map_err(|error| StoreError::failed("reading the journals of a zone", &error))?;
        let mut journals = Vec::new();
        for row in rows {
            let (id, raw, revision, replaces, point) =
                row.map_err(|error| StoreError::failed("reading the journals of a zone", &error))?;
            let unreadable = |problem: &str| StoreError::unreadable("journals", hex(&id), problem);
            let journal = <[u8; 16]>::try_from(id.as_slice())
                .map_err(|_| unreadable("a journal id that is not 16 octets"))?;
            let row = journal_row(&journal, raw)?;
            let first_revision = revision
                .map(|revision| u64::try_from(revision).map(Revision::new))
                .transpose()
                .map_err(|_| unreadable("a negative first revision"))?;
            let replaces = match (replaces, point) {
                (Some(from), Some(point)) => Some((
                    <[u8; 16]>::try_from(from.as_slice())
                        .map_err(|_| unreadable("a link to a journal id that is not 16 octets"))?,
                    u64::try_from(point).map_err(|_| unreadable("a negative point"))?,
                )),
                _ => None,
            };
            journals.push(ZoneJournal {
                journal,
                row,
                first_revision,
                replaces,
            });
        }
        Ok(journals)
    }

    /// One command, or `None` when this identifier has not been seen.
    pub fn get(&self, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
        read_one(&self.lock(), id)
    }

    /// The command that was given this revision, or `None` for a revision no
    /// command claims.
    ///
    /// A query rather than a walk of the audit trail. The caller wants one row
    /// out of a table that only grows, and reading a page of the newest rows
    /// and looking through it stops finding the answer as soon as the log is
    /// longer than the page. Found by review.
    ///
    /// The revision is a [`Revision`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(ledger: &state::ControlStore) {
    ///     let _ = ledger.by_revision(7_u64);
    /// }
    /// ```
    ///
    /// The same call with a revision builds:
    ///
    /// ```
    /// fn takes(ledger: &state::ControlStore) {
    ///     let _ = ledger.by_revision(tadoru_core::Revision::new(7));
    /// }
    /// ```
    pub fn by_revision(&self, revision: Revision) -> Result<Option<Recorded>, StoreError> {
        let Ok(revision) = i64::try_from(revision.value()) else {
            return Ok(None);
        };
        self.lock()
            .query_row(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at, changes
                 FROM commands WHERE revision = ?1",
                params![revision],
                row_with_changes,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a command by revision", &error))?
            .transpose()
    }

    /// Every command a restart still has something to do about: the changes of the configuration in
    /// the order of their revisions, then the commands without a revision, oldest first.
    ///
    /// `received` is discarded and `staged` is finished. Both are read at
    /// startup, before anything else writes.
    ///
    /// The query asks for everything that is **not** finished rather than for
    /// the two states this build knows are unfinished. A row written by a newer
    /// build carries a state this one cannot read, and naming the wanted states
    /// would skip it silently and walk past work left half done. Written this
    /// way it reaches the decoder, which refuses it. Found by review.
    pub fn unfinished(&self) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at
                 FROM commands WHERE state NOT IN (?1, ?2)
                 ORDER BY revision IS NULL, revision, received_at",
            )
            .map_err(|error| StoreError::failed("preparing the unfinished query", &error))?;

        let rows = statement
            .query_map(
                params![
                    CommandState::Activated.label(),
                    CommandState::Failed.label()
                ],
                |row| check::decoded(row, row_to_recorded(row)),
            )
            .map_err(|error| StoreError::failed("reading unfinished commands", &error))?;

        collect(rows)
    }

    /// The newest change of the configuration that was refused, or `None` when none was. A
    /// command that makes no revision, such as a change of the records of a zone, is not one.
    ///
    /// One row rather than a page of them, because `/health` asks this on every
    /// check. Reading the audit page to find it would read two
    /// hundred rows to use one.
    pub fn last_failure(&self) -> Result<Option<Recorded>, StoreError> {
        let connection = self.lock();
        connection
            .query_row(
                LAST_FAILURE,
                params![CommandState::Failed.label()],
                row_to_recorded,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading the last failure", &error))?
            .transpose()
    }

    /// The newest revision whose command activated, or `None` where no revision ever ran. A start
    /// with no pointer asks it: a ledger that ran a revision lost its pointer, and one that never
    /// ran one holds only the attempts of a first start.
    pub fn last_activated(&self) -> Result<Option<Revision>, StoreError> {
        let highest: Option<i64> = self
            .lock()
            .query_row(
                "SELECT MAX(revision) FROM commands WHERE state = ?1 AND revision IS NOT NULL",
                params![CommandState::Activated.label()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the last activated revision", &error))?;
        highest
            .map(|revision| {
                u64::try_from(revision).map(Revision::new).map_err(|_| {
                    StoreError::unreadable("commands", "the revisions", "a negative revision")
                })
            })
            .transpose()
    }

    /// Every command that made a revision, newest first: the history of the configuration, which
    /// `GET /api/revisions` lists. The filter runs before the limit, so a page of changes of
    /// records does not push the revisions off it. Review found the route filtering after the
    /// limit of the audit.
    ///
    /// One page at a time: `before` keeps the rows with a smaller revision, and the next page
    /// takes the smallest revision of this one. A row that arrives between two reads is newer than
    /// both pages, so it moves no row of a later page.
    pub fn revisions(
        &self,
        before: Option<Revision>,
        limit: usize,
    ) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let limit = limit.min(MAX_AUDIT_ROWS) as i64;
        let (query, before) = match before {
            // A number past what SQLite holds is above every revision, which is the first page.
            Some(before) => (
                REVISIONS_BEFORE,
                Some(i64::try_from(before.value()).unwrap_or(i64::MAX)),
            ),
            None => (REVISIONS, None),
        };
        let mut statement = connection
            .prepare(query)
            .map_err(|error| StoreError::failed("preparing the revisions query", &error))?;
        let rows = match before {
            Some(before) => statement.query_map(params![limit, before], row_with_changes),
            None => statement.query_map(params![limit], row_with_changes),
        }
        .map_err(|error| StoreError::failed("reading the revisions", &error))?;
        collect(rows)
    }

    /// The audit trail: every command but an RFC 2136 update, newest first, with its origin, its
    /// time, its outcome and its revision, where it made one. A DHCP server renews a name every few
    /// seconds, and those rows would push what an operator did off the page. A change of records
    /// through the API stays, with no revision.
    pub fn audit(&self, since: UnixSeconds, limit: usize) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(AUDIT)
            .map_err(|error| StoreError::failed("preparing the audit query", &error))?;

        let rows = statement
            .query_map(
                params![since.value(), limit.min(MAX_AUDIT_ROWS) as i64],
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading the audit trail", &error))?;

        collect(rows)
    }
}

/// What the ledger holds of one journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    /// `None` for a row from before migration 5. The header of the file gives the zone then.
    pub zone: Option<String>,
    /// The base of the header of the journal.
    pub base: u64,
    /// The checksum of the header base.
    pub base_checksum: [u8; 32],
    /// The journal keeps no frame of the one it replaces.
    pub remake: bool,
    /// The file was put in place once, and synced. It says nothing of whether the file is there
    /// now.
    pub in_place: bool,
    /// What the writer of a cut or a remake read of the journal that it replaced, or
    /// `None`: a first journal, or a row from before migration 19.
    pub freeze_read: Option<FreezeRead>,
}

/// The checks of `JournalRow` on a row of `journals`.
fn journal_row(journal: &[u8; 16], raw: RawJournal) -> Result<JournalRow, StoreError> {
    Ok(JournalRow {
        zone: raw.zone,
        base: u64::try_from(raw.base)
            .map_err(|_| StoreError::unreadable("journals", hex(journal), "a negative base"))?,
        base_checksum: raw.base_checksum.try_into().map_err(|_| {
            StoreError::unreadable("journals", hex(journal), "a checksum of the wrong size")
        })?,
        remake: raw.remake,
        in_place: raw.in_place,
        freeze_read: raw
            .freeze_read
            .map(|text| {
                FreezeRead::from_label(&text).ok_or_else(|| {
                    StoreError::unreadable(
                        "journals",
                        hex(journal),
                        "a reading of a freeze state that it does not know",
                    )
                })
            })
            .transpose()?,
    })
}

/// One journal that the chain of a zone reads, from `ControlStore::journals_of`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneJournal {
    pub journal: [u8; 16],
    pub row: JournalRow,
    /// The revision served when the applier made it, where the ledger holds it.
    pub first_revision: Option<Revision>,
    /// The journal that it replaces, and the point of the cut, which is 0 for a remake.
    pub replaces: Option<([u8; 16], u64)>,
}

/// A row of `journals` as SQLite gives it, before the checks of `JournalRow`.
struct RawJournal {
    zone: Option<String>,
    base: i64,
    base_checksum: Vec<u8>,
    remake: bool,
    in_place: bool,
    freeze_read: Option<String>,
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// How a header base of a file stands to the base that the ledger records for its journal.
enum Raised {
    /// The same base, with the same checksum.
    Same,
    /// A higher base, as the database column holds it.
    Up(i64),
    /// A lower base, the same base with another checksum, or a base past what the ledger holds.
    Refused,
}

/// How `base` and `checksum`, of a file, stand to `recorded` and `recorded_checksum`, of the
/// ledger. A base never moves back, and one sequence has one checksum.
fn raised(recorded: i64, recorded_checksum: &[u8], base: u64, checksum: [u8; 32]) -> Raised {
    let Ok(base) = i64::try_from(base) else {
        return Raised::Refused;
    };
    match base.cmp(&recorded) {
        std::cmp::Ordering::Less => Raised::Refused,
        std::cmp::Ordering::Equal if recorded_checksum == checksum.as_slice() => Raised::Same,
        std::cmp::Ordering::Equal => Raised::Refused,
        std::cmp::Ordering::Greater => Raised::Up(base),
    }
}

/// Insert a journal that is not in place. An id that `journals` holds is refused. So is an id that
/// a link names as replaced, because the journal replaced comes before the one that replaces it,
/// and the id of zeros, which a header uses for no journal.
/// Any other failure of the statement is a failure of the ledger.
fn insert_journal(
    transaction: &rusqlite::Transaction<'_>,
    journal: [u8; 16],
    (zone, base, base_checksum): (&str, u64, [u8; 32]),
    remake: bool,
    freeze_read: Option<FreezeRead>,
) -> Result<(), StoreError> {
    if zone.is_empty() {
        return Err(StoreError::refused(&"a journal cannot name an empty zone"));
    }
    if journal == [0; 16] {
        return Err(StoreError::refused(
            &"the id of zeros means no journal, so no journal takes it",
        ));
    }
    let base = i64::try_from(base)
        .map_err(|_| StoreError::refused(&"a base past what the ledger holds"))?;
    let known: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM journals WHERE journal = ?1)
                 OR EXISTS (SELECT 1 FROM journal_links WHERE replaces = ?1)",
            params![journal.as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading a journal", &error))?;
    if known {
        return Err(StoreError::refused(&format!(
            "journal {} was recorded before, or another journal replaced it",
            hex(&journal)
        )));
    }
    transaction
        .execute(
            "INSERT INTO journals
               (journal, zone, base, base_checksum, remake, in_place, freeze_read)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                journal.as_slice(),
                zone,
                base,
                base_checksum.as_slice(),
                remake,
                freeze_read.map(FreezeRead::label)
            ],
        )
        .map_err(|error| StoreError::failed("recording a journal", &error))?;
    Ok(())
}

/// The first revision as a row holds it: from 1 to `i64::MAX`.
fn first_revision_row(revision: u64) -> Result<i64, StoreError> {
    i64::try_from(revision)
        .ok()
        .filter(|revision| *revision >= 1)
        .ok_or_else(|| {
            StoreError::refused(&"a first revision of 0 or past the range of the ledger")
        })
}

fn insert_first_revision(
    transaction: &rusqlite::Transaction<'_>,
    journal: [u8; 16],
    revision: i64,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO journal_first_revision (journal, revision) VALUES (?1, ?2)",
            params![journal.as_slice(), revision],
        )
        .map_err(|error| StoreError::failed("recording the first revision of a journal", &error))?;
    Ok(())
}

/// How a journal replaces another. A cut keeps the frames of `from` up to `at`, and its
/// header base. A remake keeps no frame, and it can replace no journal at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    Cut { from: [u8; 16], at: u64 },
    Remake { from: Option<[u8; 16]> },
}

/// What the writer of a cut or a remake read of the journal that it replaced, so the start can
/// tell whether the freeze state of the zone carried over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeRead {
    /// It read that journal whole to its known end, that journal was itself certain, and the new
    /// journal starts in the same freeze state.
    Read,
    /// Anything else: a frame that it did not read can hold a freeze.
    Unread,
    /// The command applier made it in a process that held the freeze state of the zone, not
    /// frozen.
    Held,
}

impl FreezeRead {
    /// The text of the column `freeze_read`.
    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Unread => "unread",
            Self::Held => "held",
        }
    }

    /// The reading that the text `text` of the column names, or `None` for a text that names
    /// none.
    fn from_label(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Self::Read),
            "unread" => Some(Self::Unread),
            "held" => Some(Self::Held),
            _ => None,
        }
    }
}

/// Where a transaction sits in the journal of a zone: the random id of the journal and the
/// sequence number. The ledger holds it as an integer of SQLite, so a sequence past `i64::MAX` is
/// refused before anything is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalPlace {
    pub journal: [u8; 16],
    pub sequence: u64,
}

impl JournalPlace {
    /// The place as a row holds it.
    fn row(&self) -> Result<([u8; 16], i64), StoreError> {
        let sequence = i64::try_from(self.sequence).map_err(|_| StoreError::Failed {
            operation: "finishing a command in its journals",
            problem: format!("sequence {} is past what the ledger holds", self.sequence),
        })?;
        Ok((self.journal, sequence))
    }

    /// The place a row holds.
    fn from_row(journal: &[u8], sequence: i64) -> Result<Self, StoreError> {
        let journal: [u8; 16] = journal.try_into().map_err(|_| {
            StoreError::unreadable(
                "journal_places",
                "journal",
                "a journal id that is not 16 octets",
            )
        })?;
        let sequence = u64::try_from(sequence).map_err(|_| {
            StoreError::unreadable("journal_places", "sequence", "a negative sequence")
        })?;
        Ok(Self { journal, sequence })
    }
}

/// What `record` did, and with `()` in place of the revision, what `record_without_revision` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<T = Revision> {
    /// Written down: with this revision allocated by `record`, and with `()` by
    /// `record_without_revision`.
    Recorded(T),
    /// This identifier was already used. Nothing was written, and here is what
    /// happened the first time.
    AlreadyRecorded(Recorded),
}

/// A command that [`ControlStore::record_attempt`] recorded: the name it took, which is the
/// identifier or an attempt of it, and its revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub id: CommandId,
    pub revision: Revision,
}

/// The entry of command `id` from the columns of its row of `acme_records`.
fn acme_entry_of(
    id: &CommandId,
    action: &str,
    digest: Vec<u8>,
    removes: Option<String>,
) -> Result<AcmeEntry, StoreError> {
    let unreadable = |why: &str| StoreError::unreadable("acme_records", id.as_str(), why);
    let action = match (action, removes) {
        ("add", None) => AcmeAction::Add,
        ("remove", Some(add)) => AcmeAction::Remove {
            add: CommandId::new(add).ok_or_else(|| unreadable("an empty add"))?,
        },
        _ => return Err(unreadable("an action that does not match its add")),
    };
    let digest = digest
        .try_into()
        .map_err(|_| unreadable("a digest of the wrong size"))?;
    Ok(AcmeEntry { action, digest })
}

/// What a command of the record of an ACME challenge does, as the ledger keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeAction {
    /// It adds the record.
    Add,
    /// It removes the record that the command `add` added.
    Remove { add: CommandId },
}

/// The entry of a command of the record of an ACME challenge, which the ledger writes with its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeEntry {
    pub action: AcmeAction,
    /// The SHA-256 of the zone, the owner and the value of the record, which an add and each
    /// removal of it share. The proof of a removal compares it.
    pub digest: [u8; 32],
}

/// An add of an ACME record that the ledger holds, from [`ControlStore::held_adds`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAdd {
    pub id: CommandId,
    /// The state of its command. Only an `activated` add proves a removal.
    pub state: CommandState,
    /// Its record in words, or `None` for a row from before migration 8.
    pub record: Option<AcmeTxt>,
}

/// The record of an ACME command in words, as the ledger keeps it beside its entry: the id of the
/// zone, the owner in text, and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeTxt {
    pub zone: String,
    pub owner: String,
    pub value: String,
}

/// The audit row of a journal command, such as `tadoru zone journal remake`, which the ledger
/// writes in the transaction that records its journal.
#[derive(Debug, Clone, Copy)]
pub struct JournalCommand<'a> {
    /// The identifier of the command, new for each run.
    pub id: &'a CommandId,
    /// Who ran it. A command run at the terminal records `ChangeOrigin::Api` with the name of the
    /// user, as the other commands of the command line do. A dynamic update and an ACME record are
    /// refused.
    pub origin: &'a ChangeOrigin,
    /// What it did, as the audit log shows it.
    pub summary: &'a str,
    /// When it ran, in seconds since 1970. The row is received and finished then.
    pub now: UnixSeconds,
}

/// The names and states of the rows of `id` and of its attempts, newest first: `id` itself, and
/// every id from `id#` up to `id$`, the byte after `#`, as a range of the primary key, each then
/// held to [`CommandId::is_attempt_of`]. Three narrow columns, so a lookup under the lock of the
/// applier reads no `changes` and no `generation`, and an old row that does not read in full does
/// not stop it. Only the newest is read in full ([`newest_of`]). Found by review.
const ATTEMPTS: &str = "SELECT id, state FROM commands
     WHERE id = ?1 OR (id >= ?2 AND id < ?3)
     ORDER BY revision DESC";

/// [`ControlStore::newest_attempt`] on `connection`.
fn newest_of(connection: &Connection, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
    match attempts_of(connection, id)?.into_iter().next() {
        Some((newest, _)) => read_one(connection, &newest),
        None => Ok(None),
    }
}

/// [`ControlStore::answer_of`] on `connection`.
fn answer_of(
    connection: &Connection,
    id: &CommandId,
    again: Again,
) -> Result<Option<Recorded>, StoreError> {
    let Some(newest) = newest_of(connection, id)? else {
        return Ok(None);
    };
    // A row that landed or has not settled is the answer, and so is a row with no revision, which
    // names another kind of command.
    if newest.state != CommandState::Failed || newest.revision.is_none() {
        return Ok(Some(newest));
    }
    let judged = match again {
        Again::Never => false,
        Again::Always => true,
        Again::Below(most) => refused_attempts(connection, id)? < u64::from(most),
    };
    Ok((!judged).then_some(newest))
}

/// How many attempts of `id` were refused, from their names and states alone.
fn refused_attempts(connection: &Connection, id: &CommandId) -> Result<u64, StoreError> {
    let failed = CommandState::Failed.label();
    let refused = attempts_of(connection, id)?
        .into_iter()
        .filter(|(_, state)| state == failed)
        .count();
    Ok(u64::try_from(refused).unwrap_or(u64::MAX))
}

/// The name and the state, as written, of each row of `id` and of its attempts, newest first.
fn attempts_of(
    connection: &Connection,
    id: &CommandId,
) -> Result<Vec<(CommandId, String)>, StoreError> {
    let from = format!("{id}#");
    let to = format!("{id}$");
    let mut statement = connection
        .prepare(ATTEMPTS)
        .map_err(|error| StoreError::failed("preparing the read of a command", &error))?;
    let rows = statement
        .query_map(params![id.as_str(), from, to], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|error| StoreError::failed("reading a command", &error))?;
    let mut found = Vec::new();
    for row in rows {
        let (name, state) = row.map_err(|error| StoreError::failed("reading a command", &error))?;
        if let Some(name) = CommandId::new(name)
            && name.is_attempt_of(id)
        {
            found.push((name, state));
        }
    }
    Ok(found)
}

/// The revision after the highest one in the table. No number past the highest is no number that
/// a save gets, so it is a refusal.
fn next_of(connection: &Connection) -> Result<u64, StoreError> {
    let highest: Option<i64> = connection
        .query_row("SELECT MAX(revision) FROM commands", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("reading the highest revision", &error))?;
    let next = highest.unwrap_or(0).checked_add(1).ok_or_else(|| {
        StoreError::unreadable("commands", "the revisions", "no revision past the highest")
    })?;
    u64::try_from(next)
        .map_err(|_| StoreError::unreadable("commands", "the revisions", "a negative revision"))
}

fn read_one(connection: &Connection, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
    connection
        .query_row(
            "SELECT id, revision, origin, actor, summary, state, problem, generation,
                    received_at, finished_at, changes
             FROM commands WHERE id = ?1",
            params![id.as_str()],
            row_with_changes,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a command", &error))?
        .transpose()
}

/// One row, or the reason it cannot be read.
///
/// The inner `Result` is not noise. A row holding a state or an origin this
/// binary does not know is a row written by another version, and guessing at it
/// is how an audit trail starts lying.
type RowResult = Result<Recorded, StoreError>;

/// A row of the ten columns that every read of a command selects, with no `changes`.
fn row_to_recorded(row: &rusqlite::Row<'_>) -> rusqlite::Result<RowResult> {
    row_read(row, false)
}

/// [`row_to_recorded`] for a query that selects `changes` after the ten columns: the reads of the
/// history and of one command. The audit, the last failure and the recovery do not read it, so
/// they do not carry it.
fn row_with_changes(row: &rusqlite::Row<'_>) -> rusqlite::Result<RowResult> {
    row_read(row, true)
}

fn row_read(row: &rusqlite::Row<'_>, with_changes: bool) -> rusqlite::Result<RowResult> {
    let id: String = row.get(0)?;
    let revision: Option<i64> = row.get(1)?;
    let origin: String = row.get(2)?;
    let actor: Option<String> = row.get(3)?;
    let summary: String = row.get(4)?;
    let state: String = row.get(5)?;
    let problem: Option<String> = row.get(6)?;
    let generation: Option<Vec<u8>> = row.get(7)?;
    let received_at: i64 = row.get(8)?;
    let finished_at: Option<i64> = row.get(9)?;
    let changes: Option<String> = match with_changes {
        true => row.get(10)?,
        false => None,
    };

    Ok(build(
        id,
        revision,
        &origin,
        actor.as_deref(),
        summary,
        &state,
        problem,
        generation,
        received_at,
        finished_at,
        changes,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build(
    id: String,
    revision: Option<i64>,
    origin: &str,
    actor: Option<&str>,
    summary: String,
    state: &str,
    problem: Option<String>,
    generation: Option<Vec<u8>>,
    received_at: i64,
    finished_at: Option<i64>,
    changes: Option<String>,
) -> RowResult {
    let Some(command_id) = CommandId::new(id.clone()) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            "an empty identifier",
        ));
    };
    let Some(origin) = ChangeOrigin::from_parts(origin, actor) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            format!("an origin this build does not know: {origin:?}"),
        ));
    };
    let Some(state) = CommandState::from_label(state) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            format!("a state this build does not know: {state:?}"),
        ));
    };
    let revision = match revision.map(u64::try_from) {
        None => None,
        Some(Ok(revision)) => Some(Revision::new(revision)),
        Some(Err(_)) => {
            return Err(StoreError::unreadable(
                "commands",
                id,
                format!("a revision that is not a number of one: {revision:?}"),
            ));
        }
    };

    Ok(Recorded {
        id: command_id,
        revision,
        origin,
        summary,
        state,
        problem,
        generation,
        received_at: UnixSeconds::new(received_at),
        finished_at: finished_at.map(UnixSeconds::new),
        changes,
    })
}

fn collect<I>(rows: I) -> Result<Vec<Recorded>, StoreError>
where
    I: Iterator<Item = rusqlite::Result<RowResult>>,
{
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|error| StoreError::failed("reading a row", &error))??);
    }
    Ok(out)
}

/// Refuse the database at `path` where it is missing, where this user cannot read it, and where it
/// is no regular file, such as a link or a FIFO. Looked at before SQLite opens it, so a refusal
/// says why: SQLite gives one message for the first two. The look follows no link and does not
/// block, so a FIFO at the name, or a link to one, refuses at once rather than wait for a writer.
fn readable(path: &Path) -> Result<(), StoreError> {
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
    .map_err(|error| {
        refused(match error {
            rustix::io::Errno::NOENT => {
                "does not exist, so nothing records the revisions of this state root".to_string()
            }
            rustix::io::Errno::ACCESS | rustix::io::Errno::PERM => {
                "cannot be read by this user. It is the server's alone: run the command as the \
                 user of the server, or as root"
                    .to_string()
            }
            rustix::io::Errno::LOOP => String::from("is a link, not a regular file"),
            error => std::io::Error::from(error).to_string(),
        })
    })?;
    let stat = rustix::fs::fstat(&opened)
        .map_err(|error| refused(std::io::Error::from(error).to_string()))?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Ok(()),
        _ => Err(refused(String::from("is not a regular file"))),
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by [`ControlStore::fail_next_close_for_tests`]: the next close on this thread fails.
    static FAIL_NEXT_CLOSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The side file `suffix` of the database at `path`, such as `-wal`.
fn side_file(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// `path` as the path of a `file:` URI: each byte outside the unreserved set of RFC 3986, and
/// other than `/`, written as `%XX`.
fn uri_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    let mut out = String::new();
    for &byte in path.as_os_str().as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// What the tests of another crate need of the ledger. Only the feature `test-support` builds it, and
/// only in a build with debug assertions. Only the tests of `tadoru`, `api` and `config` turn the
/// feature on.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod testing {
    use std::cell::Cell;
    use std::path::Path;

    use crate::error::StoreError;

    thread_local! {
        static DRAWN: Cell<Option<[u8; 16]>> = const { Cell::new(None) };
    }

    /// Draw `octets` as the random part of the id of each change of records that this thread
    /// starts, or draw at random again with `None`. Two copies of a root then start one change
    /// under one command id, so a test can hold the answer that a start recovers to the answer of a
    /// landing.
    pub fn draw_record_ids(octets: Option<[u8; 16]>) {
        DRAWN.with(|drawn| drawn.set(octets));
    }

    /// The octets that [`draw_record_ids`] set, where it set them.
    pub(crate) fn drawn() -> Option<[u8; 16]> {
        DRAWN.with(Cell::get)
    }

    /// Make the ledger of `state_root` with its first `migrations` migrations alone, as an older
    /// build left it, and give its connection back. A count past the last takes them all.
    pub fn open_through(
        state_root: &Path,
        migrations: usize,
    ) -> Result<rusqlite::Connection, StoreError> {
        let migrations = super::MIGRATIONS
            .get(..migrations)
            .unwrap_or(super::MIGRATIONS);
        super::open(
            &state_root.join(super::FILE),
            super::Durability::Flush,
            migrations,
        )
    }

    /// The schema version of the ledger of `state_root`, through a read-only connection to a file
    /// that nothing changes (`immutable=1`), so the read migrates nothing and writes no file. A
    /// ledger with no schema yet reads 0.
    pub fn version_read_only(state_root: &Path) -> Result<u32, StoreError> {
        let path = state_root.join(super::FILE);
        let connection = rusqlite::Connection::open_with_flags(
            format!("file:{}?mode=ro&immutable=1", super::uri_path(&path)),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
        let found: Option<u32> = connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::unopenable(&path, &error))?;
        Ok(found.unwrap_or(0))
    }
}

/// A build without debug assertions holds no module above. A twin of its name makes such a build fail to
/// compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod testing {}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod queue_tests;

#[cfg(test)]
mod check_tests;

#[cfg(test)]
mod guard_tests;
