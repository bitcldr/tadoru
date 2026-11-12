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
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState};

use crate::error::StoreError;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
use crate::open::open;
use crate::open::{Durability, Freed, Migration, open_versioned};

mod freeze_statements;
mod journal_history;
mod ledger_prune;
mod record_changes;
mod witness_commands;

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
/// which writes its own: the prefix `records:` is the audit of record changes (ADR-095 Decision 10),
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
    // records with it (`docs/09-authoritative-zones/05-dynamic-updates.md`). A table of their own,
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
    // and makes no generation (ADR-070, ADR-075). SQLite cannot drop `NOT NULL` from a column, so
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
    // The revision that was served when the command applier made a journal (ADR-076). A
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
    // What the start needs to tell a lost journal from one that was never made (ADR-079).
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
    // `journal_links` holds the link from a journal to the journal that replaces it. In the terms
    // of ADR-079, the link goes out of `replaces` and into `journal`. `UNIQUE` on `replaces` keeps
    // a journal to at most one link out, and the key on `journal` to at most one link in. The
    // foreign key ties the link to the row of the journal it goes into, with its `remake`, so the
    // two flags cannot disagree. A check keeps the point of a remake at 0. A later rebuild of
    // `journals` must keep `UNIQUE (journal, remake)`, because the foreign key needs it.
    // `replaces` has no foreign key, because a header can name a journal that the ledger never
    // recorded. A remake with no journal to replace has no link.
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
    // The audit leaves out the RFC 2136 updates alone, which make no revision (ADR-075). A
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
    // The records of ACME challenges (ADR-082). One row for each command of the record of a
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
    // line from these, and a digest alone cannot give the value back (ADR-082). Empty in a row
    // from before this migration.
    Migration {
        version: 8,
        statements: "
            ALTER TABLE acme_records ADD COLUMN zone TEXT;
            ALTER TABLE acme_records ADD COLUMN owner TEXT;
            ALTER TABLE acme_records ADD COLUMN value TEXT;
        ",
    },
    // The stored result of each change of records through the API (ADR-095, Decision 6), and
    // then its triggers. `record_changes` says what each column and trigger holds.
    Migration {
        version: 9,
        statements: record_changes::MIGRATION_9,
    },
    Migration {
        version: 10,
        statements: record_changes::MIGRATION_10,
    },
    // What the quotas of record changes count, and the era of a restore (ADR-095 Decision 10).
    Migration {
        version: 11,
        statements: record_changes::MIGRATION_11,
    },
    // The audit of record changes, kept whole by the ledger (ADR-095 Decision 10).
    Migration {
        version: 12,
        statements: record_changes::MIGRATION_12,
    },
    // The index of the prune of the ledger (ADR-157).
    Migration {
        version: 13,
        statements: ledger_prune::MIGRATION_13,
    },
    // The stamp of the prune of the ledger (ADR-166).
    Migration {
        version: 14,
        statements: ledger_prune::MIGRATION_14,
    },
    // The index of migration 13 goes, since the stamp took its place (ADR-166).
    Migration {
        version: 15,
        statements: ledger_prune::MIGRATION_15,
    },
    // What each command changed, by file and by setting, as TOML text that `config` writes and
    // reads (`docs/10-web-console/04-revision-history.md`). `ADD COLUMN` touches no row, so it costs
    // the same for any size of history, and a row from before this migration holds none.
    Migration {
        version: 16,
        statements: "ALTER TABLE commands ADD COLUMN changes TEXT;",
    },
    // The audit rows of the commands of the serial witness, and its mark (ADR-194).
    Migration {
        version: 17,
        statements: witness_commands::MIGRATION_17,
    },
    // The prune of the ledger takes the finished moves of the serial witness too (R-W8-006).
    Migration {
        version: 18,
        statements: ledger_prune::MIGRATION_18,
    },
    // Whether the writer of a cut or a remake read the journal that it replaced to its end, so the
    // freeze state carried over (ADR-309). A first journal holds none, and so does a row from
    // before this migration, which the start reads as a replacement that did not read.
    Migration {
        version: 19,
        statements: "
            ALTER TABLE journals ADD COLUMN freeze_read TEXT
                CHECK (freeze_read IS NULL OR freeze_read IN ('read', 'unread', 'held'));
        ",
    },
    // The intent of version 2 of an audited command of the serial witness: the stated EXPIRE and
    // the quarantine row of each apex (ADR-195, task 13a). An older build refuses the file after
    // it, as after any migration.
    Migration {
        version: 20,
        statements: witness_commands::MIGRATION_20,
    },
    // The statements of a freeze state of `tadoru zone journal settle-freeze` (ADR-194 Decision
    // 10, ADR-315). An older build refuses the file after it, as after any migration.
    Migration {
        version: 21,
        statements: freeze_statements::MIGRATION_21,
    },
    // The intent of version 3 of an audited command of the serial witness: the arcs of old
    // serials of each quarantine row and the stated arc (ADR-322, task 14b4). An older build
    // refuses the file after it, as after any migration.
    Migration {
        version: 22,
        statements: witness_commands::MIGRATION_22,
    },
    // The lists `replace`, `notes` and `file`, the kind of a row and the counts of an import
    // (ADR-334 points 9 and 10). SQLite changes no `CHECK` in place, so the table is built again.
    Migration {
        version: 23,
        statements: record_changes::MIGRATION_23,
    },
    // The prune of the ledger takes the finished expiry sweeps too (ADR-334 point 7).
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
    pub revision: Option<u64>,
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
    pub received_at: i64,
    pub finished_at: Option<i64>,
    /// What the command changed, by file and by setting, as the applier wrote it down
    /// ([`ControlStore::set_changes`]). Opaque here, as `generation` is. `None` for a row from
    /// before migration 16, for a command that did not get as far as a set of files, and in the
    /// rows of the audit, the last failure and the recovery, which do not read it.
    pub changes: Option<String>,
}

/// Revisions, commands, and the audit trail.
pub struct ControlStore {
    /// A `Mutex` rather than a pool. There is one writer by design, the
    /// operations are short, and a pool would add a way for two connections to
    /// hold two transactions against a database that permits one writer.
    connection: Mutex<Connection>,
    path: PathBuf,
}

impl ControlStore {
    /// Open it under the state root, creating and migrating as needed.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        // FAST: the ledger holds no secret (ADR-012), so a delete zeroes its cells and adds no
        // write. The pages that the prune frees keep their bytes (ADR-328 point 6).
        let (connection, before) =
            open_versioned(&path, Durability::Flush, Freed::ZeroedInPlace, MIGRATIONS)?;
        // The rebuild of migration 23 leaves the space of the old table in the file and its log.
        if (1..23).contains(&before) {
            record_changes::give_back(&connection, &path);
        }
        Ok(Self {
            connection: Mutex::new(connection),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Close the store, and fold its write-ahead log into its file first: for the ledger that a
    /// restore stages, writes in its preflight and then puts in place, which copies the file alone
    /// (task 17e1 of `12-zone-replication/01-serial-witness.md`, R-B14A-C01). A write that stayed
    /// in the `-wal` would not reach the state root, such as the mark that the witness exists.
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
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if FAIL_NEXT_CLOSE.with(|fail| fail.replace(false)) {
            return Err(failed(String::from("a test failed the checkpoint")));
        }
        // TRUNCATE: every frame folded in, and the log cut to nothing. The first column is 1
        // where another connection kept a frame in it.
        let folded: (i64, i64, i64) = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|error| failed(error.to_string()))?;
        connection
            .close()
            .map_err(|(_, error)| failed(error.to_string()))?;
        if folded.0 != 0 {
            return Err(failed(format!(
                "another connection kept {} of its frames in the log",
                folded.1.saturating_sub(folded.2)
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
    /// export` with the server stopped (`09-authoritative-zones/04-zone-files.md`).
    ///
    /// The lock holds every writer off, so the database is read as a file that nothing changes
    /// (`immutable=1`), which makes no `-wal` or `-shm` file. The connection is read-only and runs
    /// no migration, so every write of this store fails, and it makes no file in the state root.
    /// A missing database is refused, and so is a `-wal` that is not empty: a log that the last
    /// run left, which only an owner folds in. The schema must be the newest of this build,
    /// because the reads of the ledger name every table of it.
    pub fn open_read_only(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        readable(&path)?;
        let wal = side_file(&path, "-wal");
        if std::fs::metadata(&wal).is_ok_and(|metadata| metadata.len() > 0) {
            return Err(StoreError::Unopenable {
                path: wal,
                problem: "holds a log that the last run did not fold into the database, which \
                          only its owner does. Start the server once, which recovers it"
                    .to_string(),
            });
        }
        let connection = Connection::open_with_flags(
            format!(
                "file:{}?mode=ro&immutable=1",
                uri_path(&crate::open::resolved(&path)?)
            ),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_URI
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|error| StoreError::unopenable(&path, &error))?;
        let found: Option<u32> = connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(|error| StoreError::unopenable(&path, &error))?;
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
        Ok(Self {
            connection: Mutex::new(connection),
            path,
        })
    }

    /// The connection, for a test that has to write a row this API cannot.
    ///
    /// Recovery has to cope with rows an earlier version or an interrupted run
    /// left behind, and the only way to test that is to write one.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn lock_for_tests(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.lock()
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
    /// build fail to compile where the gate is lost (`04-command-write-path.md`).
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn lock_for_tests(&self) {}

    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn stage_again_for_tests(&self) {}

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock means a thread panicked holding it. The database is
        // not damaged by that, and refusing every later write would turn one
        // panic into a server that cannot record anything.
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a command and allocate its revision, in one transaction, as
    /// [`ControlStore::record_attempt`] does with [`Again::Never`]: a repeated identifier returns
    /// what its newest attempt recorded, without writing anything.
    pub fn record(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        now: i64,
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
    /// A repeated identifier returns what was recorded the first time, without
    /// writing anything. That is what makes a retry after a timeout safe. The row that answers is
    /// the newest attempt of the identifier, and where it was refused, `again` can ask for a new
    /// attempt, recorded as `<id>#<revision>` ([`ControlStore::answer_of`], ADR-200). The lookup
    /// and the write are one transaction, so nothing comes between them, from any process.
    pub fn record_attempt(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        again: Again,
        now: i64,
    ) -> Result<Outcome<Attempt>, StoreError> {
        not_a_record_change(id)?;
        // `#` is kept for the names of attempts, so a name that holds one cannot be chosen: it
        // could read as an attempt of another command (ADR-200, review DI-A06).
        if id.as_str().contains('#') {
            return Err(StoreError::refused(&format!(
                "command {id} holds `#`, which is kept for the names of attempts"
            )));
        }
        let mut connection = self.lock();
        // `BEGIN IMMEDIATE`, because this reads the highest revision and then writes a
        // row against it. A deferred transaction takes the write lock at the insert, and
        // SQLite refuses that at once when another connection committed since the read.
        // The wait a busy timeout buys does not apply to that refusal, so a backup
        // opening the databases beside this made a change fail with `database is locked`.
        // Taking the write lock first is the same rule the account writes follow
        // (ADR-026). Found by a test that ran a change and a backup together.
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;

        if let Some(existing) = answer_of(&transaction, id, again)? {
            return Ok(Outcome::AlreadyRecorded(existing));
        }

        // The next number, from the table itself rather than a counter that
        // could disagree with it. A number is skipped when a command is
        // discarded, which costs nothing: revisions are identifiers, not a
        // count of anything.
        let revision = next_of(&transaction)?;
        let name = match newest_of(&transaction, id)? {
            None => id.clone(),
            Some(_) => id.attempt(revision).ok_or_else(|| {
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
                    now,
                ],
            )
            .map_err(|error| StoreError::failed("recording a command", &error))?;

        transaction
            .commit()
            .map_err(|error| StoreError::failed("committing a command", &error))?;

        Ok(Outcome::Recorded(Attempt { id: name, revision }))
    }

    /// The newest attempt of `id`: the row of `id`, or of an attempt of it
    /// ([`CommandId::attempt`]), with the highest revision. `None` where the ledger holds neither.
    /// A repeat answers with it (ADR-200).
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
    /// [`ControlStore::record_attempt`] the same reads run in its `BEGIN IMMEDIATE` (review DI-K01).
    fn reading<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a read", &error))?;
        let found = read(&transaction)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("ending a read", &error))?;
        Ok(found)
    }

    /// The revision that the next [`ControlStore::record`] gives, read with the same query and
    /// written nowhere. For a dry run, which judges a change as the number that its save gets.
    pub fn next_revision(&self) -> Result<u64, StoreError> {
        next_of(&self.lock())
    }

    /// Record a command that makes no revision, at `received`: a change of the records of a zone,
    /// such as an RFC 2136 update, which writes the journal of its zone and makes no generation
    /// (ADR-070, ADR-075). So the revisions count changes of the configuration alone, and a DHCP
    /// server that renews every few seconds does not move them.
    ///
    /// A repeated identifier writes nothing and answers with what happened the first time, as
    /// [`ControlStore::record`] does. That row can hold a revision, where the identifier names a
    /// change of the configuration, and the caller refuses it.
    ///
    /// `zones` are the zones whose journals the command writes. They land in the transaction of
    /// the row (ADR-079). An empty list, or an empty name, is refused before anything is written.
    pub fn record_without_revision(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        zones: &[&str],
        now: i64,
    ) -> Result<Outcome<()>, StoreError> {
        // An ACME record goes through record_acme, with its entry: the prune of the ledger trusts
        // that a row of origin `acme` has one (ADR-082, ADR-157 point 1, review L2R-002). The
        // match names every origin, so a new one does not compile until it is placed (L2F-001).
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
    /// entry and the record in words in the same transaction (ADR-082). The entry of an add is
    /// held. A repeated identifier writes nothing and answers with its row.
    pub fn record_acme(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        entry: &AcmeEntry,
        record: &AcmeTxt,
        now: i64,
    ) -> Result<Outcome<()>, StoreError> {
        // The origin of an ACME record alone, so a row with an entry is a row of origin `acme`
        // (review L2R-002).
        if !matches!(origin, ChangeOrigin::Acme { .. }) {
            return Err(StoreError::refused(
                &"the record of an ACME challenge takes the origin of ACME",
            ));
        }
        let zone = record.zone.as_str();
        self.record_change(id, origin, summary, &[zone], Some((entry, record)), now)
    }

    /// Each add of an ACME record that is held, in the order of its row, whatever its state: a
    /// record that can stand in its zone until a removal of it settles (ADR-082). An add at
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
        now: i64,
    ) -> Result<Outcome<()>, StoreError> {
        if zones.is_empty() || zones.iter().any(|zone| zone.is_empty()) {
            return Err(StoreError::refused(
                &"a command without a revision names the zones it writes to",
            ));
        }
        not_a_record_change(id)?;
        let mut connection = self.lock();
        // `BEGIN IMMEDIATE` for the reason `record` gives: a read, then a write against it.
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        if let Some(existing) = read_one(&transaction, id)? {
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
                    now,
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
                .map_err(|error| StoreError::failed("recording the zones of a command", &error))?;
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
        transaction
            .commit()
            .map_err(|error| StoreError::failed("committing a command", &error))?;
        Ok(Outcome::Recorded(()))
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
    /// left to remove it (ADR-082). An add of another digest stays held. A command that is no
    /// removal fails alone.
    pub fn fail_releasing(
        &self,
        id: &CommandId,
        problem: &str,
        now: i64,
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
    /// record never stood (ADR-082). A command of another kind fails alone.
    pub fn fail_unwritten(
        &self,
        id: &CommandId,
        problem: &str,
        now: i64,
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
        now: i64,
        release: &str,
    ) -> Result<(), StoreError> {
        let mut connection = self.lock();
        let failed = |error: rusqlite::Error| StoreError::failed("failing a removal", &error);
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let changed = transaction
            .execute(
                // The stamp of the prune goes with every write of a state, so a terminal state
                // written again is stamped again after its commit (ADR-166 point 1).
                "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4, \
                 kept_from = NULL WHERE id = ?1",
                params![
                    id.as_str(),
                    CommandState::Failed.label(),
                    truncated(problem, MAX_TEXT),
                    now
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
        transaction.commit().map_err(failed)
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
    /// names the record of its revision, and a check of a tag rests on the record not changing while
    /// the server runs (ADR-099). Review found the update unbounded (ET1-004), and then a refused
    /// command that could still be staged (ETC2-004).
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
        let changed = self
            .lock()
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
            .map_err(|error| StoreError::failed("staging a command", &error))?;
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
        let changed = self
            .lock()
            .execute(
                "UPDATE commands SET changes = ?2 \
                 WHERE id = ?1 AND state = ?3 AND changes IS NULL",
                params![id.as_str(), text, CommandState::Received.label()],
            )
            .map_err(|error| StoreError::failed("writing down what a command changed", &error))?;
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
        now: i64,
    ) -> Result<(), StoreError> {
        if state == CommandState::Staged {
            return Err(StoreError::Failed {
                operation: "setting a command's state",
                problem: "staged is written by `stage`, which also records what was staged"
                    .to_string(),
            });
        }
        let problem = problem.map(|text| truncated(text, MAX_TEXT));
        let finished = (!state.needs_recovery()).then_some(now);
        self.update(
            id,
            // The stamp of the prune goes with every write of a state, so a terminal state
            // written again is stamped again after its commit (ADR-166 point 1).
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
        let changed = self
            .lock()
            .execute(sql, parameters)
            .map_err(|error| StoreError::failed("updating a command", &error))?;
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
    /// journal is synced (`docs/09-authoritative-zones/05-dynamic-updates.md`). A crash leaves the
    /// state and the places it is given together or neither. A command that is finished already is
    /// an error, and so is a place that another command holds. The highest sequence of each journal
    /// moves up with it and never down.
    pub fn finish_in_journals(
        &self,
        id: &CommandId,
        state: CommandState,
        problem: Option<&str>,
        now: i64,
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
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("finishing a command in its journals", &error))?;
        let failed = |error: rusqlite::Error| {
            StoreError::failed("finishing a command in its journals", &error)
        };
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
                // written again is stamped again after its commit (ADR-166 point 1).
                "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4, \
                 kept_from = NULL WHERE id = ?1",
                params![id.as_str(), state.label(), problem, now],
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
        transaction.commit().map_err(failed)
    }

    /// Raise the highest sequence of the journal of `place` to its sequence, alone, in a
    /// transaction of its own. The command applier writes it where `finish_in_journals` did not
    /// take the outcome of an update that is synced and served. So the ledger still witnesses that
    /// an answer depended on that transaction, and a start reads a short tail at it as lost rather
    /// than as a torn append to cut.
    pub fn record_highest(&self, place: JournalPlace) -> Result<(), StoreError> {
        let (journal, sequence) = place.row()?;
        self.lock()
            .execute(
                "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                 ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                params![journal.as_slice(), sequence],
            )
            .map(|_| ())
            .map_err(|error| {
                StoreError::failed("recording the highest sequence of a journal", &error)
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
    pub fn first_revision(&self, journal: [u8; 16]) -> Result<Option<u64>, StoreError> {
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
                u64::try_from(revision).map_err(|_| {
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
    /// base and checksum of its header. The first revision is the revision served (ADR-076). A
    /// journal that this records has both rows, because they land in one transaction. An id that
    /// `journals` holds is refused, because an id names one journal. A revision of 0 or past
    /// `i64::MAX` is refused too.
    ///
    /// ADR-079 records a journal after its new file is written and before the move into place.
    /// The caller records it in place after the move, with `record_in_place`.
    pub fn record_journal(
        &self,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        first_revision: u64,
    ) -> Result<(), StoreError> {
        let revision = first_revision_row(first_revision)?;
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        insert_journal(
            &transaction,
            journal,
            (zone, base, base_checksum),
            false,
            None,
        )?;
        insert_first_revision(&transaction, journal, revision)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("recording a journal", &error))
    }

    /// Record a journal that a cut or a remake makes, with its first revision and its link, in
    /// one transaction (ADR-079). The journal is not in place yet. The link goes out of the
    /// journal that `replacement` names and into `journal`.
    ///
    /// The ledger refuses a link out of a journal that already has one, and a link into a journal
    /// that it recorded before. It refuses a link between journals of two zones, and a link of a
    /// journal to itself or to the id of zeros. A remake keeps no frame, so a remake with a base or
    /// a checksum is refused. A cut keeps the header base of the file of the journal it replaces,
    /// which is at or above the base that the ledger records for that journal (ADR-151). So a cut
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
    /// `freeze_read` says what the writer read of the journal that it replaces (ADR-309). The row
    /// keeps it for good.
    #[allow(clippy::too_many_arguments)]
    pub fn record_replacement(
        &self,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        first_revision: u64,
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
    /// does, with the audit row of `command` in the same transaction (ADR-079), so only the run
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
        first_revision: u64,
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
        first_revision: u64,
        replacement: Replacement,
        freeze_read: FreezeRead,
    ) -> Result<(), StoreError> {
        if let Some(command) = command {
            not_a_record_change(command.id)?;
        }
        let revision = first_revision_row(first_revision)?;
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
        // the prune of the ledger deletes by their origin (ADR-157 point 1, review L2R-002). A move
        // of the serial witness and an expiry sweep are writers of the server, and no command of an
        // operator (ADR-194, ADR-334 point 7). The match names every origin, so a new one does not
        // compile until it is placed (L2F-001).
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
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        if let Some(command) = command
            && read_one(&transaction, command.id)?.is_some()
        {
            return Err(StoreError::refused(&format!(
                "command {} is recorded already",
                command.id.as_str()
            )));
        }
        insert_journal(
            &transaction,
            journal,
            (zone, base, base_checksum),
            remake,
            Some(freeze_read),
        )?;
        insert_first_revision(&transaction, journal, revision)?;
        if let Some((from, point)) = link {
            let taken: bool = transaction
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM journal_links WHERE replaces = ?1)",
                    params![from.as_slice()],
                    |row| row.get(0),
                )
                .map_err(|error| StoreError::failed("reading the links of a journal", &error))?;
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
                        command.now,
                    ],
                )
                .map_err(|error| StoreError::failed("recording a command", &error))?;
            transaction
                .execute(
                    "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                    params![command.id.as_str(), zone],
                )
                .map_err(|error| StoreError::failed("recording the zones of a command", &error))?;
        }
        transaction
            .commit()
            .map_err(|error| StoreError::failed("recording a journal", &error))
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
    /// its file (ADR-151). The file comes first, so the ledger records a base at or below the file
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
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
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
                transaction
                    .commit()
                    .map_err(|error| StoreError::failed("recording a pruned base", &error))
            }
        }
    }

    /// Record that the file of `journal` was put in place: the applier syncs it, then records it.
    /// A journal the ledger does not hold is refused, and a second call changes nothing.
    pub fn record_in_place(&self, journal: [u8; 16]) -> Result<(), StoreError> {
        let changed = self
            .lock()
            .execute(
                "UPDATE journals SET in_place = 1 WHERE journal = ?1",
                params![journal.as_slice()],
            )
            .map_err(|error| StoreError::failed("recording a journal in place", &error))?;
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

    /// The journals that the chain of `zone` reads, in the order of recording (ADR-079): each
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
                .map(u64::try_from)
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
    pub fn by_revision(&self, revision: u64) -> Result<Option<Recorded>, StoreError> {
        let Ok(revision) = i64::try_from(revision) else {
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
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading unfinished commands", &error))?;

        collect(rows)
    }

    /// The newest change of the configuration that was refused, or `None` when none was. A
    /// command that makes no revision, such as a change of the records of a zone, is not one.
    ///
    /// One row rather than a page of them, because `/health` asks this on every
    /// check (`09-http-api.md`). Reading the audit page to find it would read two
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
    /// ran one holds only the attempts of a first start (ADR-199).
    pub fn last_activated(&self) -> Result<Option<u64>, StoreError> {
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
                u64::try_from(revision).map_err(|_| {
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
    /// both pages, so it moves no row of a later page (`04-revision-history.md`).
    pub fn revisions(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let limit = limit.min(MAX_AUDIT_ROWS) as i64;
        let (query, before) = match before {
            // A number past what SQLite holds is above every revision, which is the first page.
            Some(before) => (
                REVISIONS_BEFORE,
                Some(i64::try_from(before).unwrap_or(i64::MAX)),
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
    /// through the API stays, with no revision (ADR-075).
    pub fn audit(&self, since: i64, limit: usize) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(AUDIT)
            .map_err(|error| StoreError::failed("preparing the audit query", &error))?;

        let rows = statement
            .query_map(
                params![since, limit.min(MAX_AUDIT_ROWS) as i64],
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading the audit trail", &error))?;

        collect(rows)
    }
}

/// What the ledger holds of one journal (ADR-079).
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
    /// What the writer of a cut or a remake read of the journal that it replaced (ADR-309), or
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
    pub first_revision: Option<u64>,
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

/// How a header base of a file stands to the base that the ledger records for its journal
/// (ADR-151, point 5).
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

/// How a journal replaces another (ADR-079). A cut keeps the frames of `from` up to `at`, and its
/// header base. A remake keeps no frame, and it can replace no journal at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    Cut { from: [u8; 16], at: u64 },
    Remake { from: Option<[u8; 16]> },
}

/// What the writer of a cut or a remake read of the journal that it replaced, so the start can
/// tell whether the freeze state of the zone carried over (ADR-309).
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
pub enum Outcome<T = u64> {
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
    pub revision: u64,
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

/// What a command of the record of an ACME challenge does, as the ledger keeps it (ADR-082).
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
/// writes in the transaction that records its journal (ADR-079).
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
    pub now: i64,
}

/// The names and states of the rows of `id` and of its attempts, newest first: `id` itself, and
/// every id from `id#` up to `id$`, the byte after `#`, as a range of the primary key, each then held
/// to [`CommandId::is_attempt_of`]. Three narrow columns, so a lookup under the lock of the applier
/// reads no `changes` and no `generation`, and an old row that does not read in full does not stop
/// it. Only the newest is read in full ([`newest_of`]). Review DI-A01.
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
        Some(Ok(revision)) => Some(revision),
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
        received_at,
        finished_at,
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

/// Refuse the database at `path` where it is missing, or where this user cannot read it. Looked
/// at before SQLite opens it, so a refusal says why: SQLite gives one message for both.
fn readable(path: &Path) -> Result<(), StoreError> {
    let Err(error) = std::fs::File::open(path) else {
        return Ok(());
    };
    let problem = match error.kind() {
        std::io::ErrorKind::NotFound => {
            "does not exist, so nothing records the revisions of this state root".to_string()
        }
        std::io::ErrorKind::PermissionDenied => {
            "cannot be read by this user. It is the server's alone: run the command as the user \
             of the server, or as root"
                .to_string()
        }
        _ => error.to_string(),
    };
    Err(StoreError::Unopenable {
        path: path.to_path_buf(),
        problem,
    })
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
    /// under one command id, so a test can hold the answer that a start recovers to the answer of
    /// a landing (R8B-004).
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
/// compile where the gate is lost (`04-command-write-path.md`).
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
mod testing {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The ledger zeroes the cells that a delete drops, and adds no write for it: FAST (ADR-328
    /// point 6). Break: open it with the default of SQLite.
    #[test]
    fn the_ledger_zeroes_the_cells_that_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let set: i64 = store
            .lock()
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap();
        assert_eq!(set, 2);
    }

    /// A write that the log holds is in the file after [`ControlStore::close`], so a copy of the
    /// file alone carries it, and no log stays (R-B14A-C01). A close that fails says so. The
    /// control: a copy of the file alone while the store is open misses the write. Break: close
    /// with no checkpoint, with a connection open beside it.
    #[test]
    fn a_closed_ledger_holds_in_its_file_what_its_log_held() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        store.mark_witness_since(77).unwrap();
        let alone = dir.path().join("alone");
        std::fs::create_dir_all(&alone).unwrap();
        std::fs::copy(dir.path().join(FILE), alone.join(FILE)).unwrap();
        let copied = ControlStore::open(&alone).unwrap();
        assert_eq!(
            copied.witness_since().unwrap(),
            None,
            "the log held the write"
        );
        drop(copied);

        // A reader beside it holds the frames of the log, so the fold cannot finish.
        let reader = Connection::open(dir.path().join(FILE)).unwrap();
        reader
            .execute_batch("BEGIN; SELECT COUNT(*) FROM commands;")
            .unwrap();
        let held = ControlStore::open(dir.path()).unwrap();
        held.lock()
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        drop(store);
        let refused = held.close().unwrap_err().to_string();
        assert!(
            refused.contains("folding the log of the ledger"),
            "{refused}"
        );
        drop(reader);

        let store = ControlStore::open(dir.path()).unwrap();
        ControlStore::fail_next_close_for_tests();
        assert!(store.close().is_err(), "the hook fails the close");

        let store = ControlStore::open(dir.path()).unwrap();
        store.close().unwrap();
        let wal = side_file(&dir.path().join(FILE), "-wal");
        assert!(std::fs::metadata(&wal).map_or(true, |found| found.len() == 0));
        std::fs::copy(dir.path().join(FILE), alone.join(FILE)).unwrap();
        assert_eq!(
            ControlStore::open(&alone).unwrap().witness_since().unwrap(),
            Some(77)
        );
    }

    /// The entry of an ACME record is written with its row, and a repeat writes nothing. The add is
    /// held until a removal of the same digest settles: `activated` lets it go, through any
    /// writer, in the commit of the state. A removal that fails stays apart from it, unless it
    /// fails for good. A removal of another digest lets nothing go. An add that wrote nothing lets
    /// itself go, and a removal that wrote nothing keeps its add. An add that fails another way
    /// stays held. A commit that cannot let the add go keeps the state of the removal too. The row
    /// and its entry read in one.
    #[test]
    fn an_acme_add_is_held_until_a_removal_of_it_settles() {
        let (_dir, store) = store();
        let origin = ChangeOrigin::Acme {
            zone: "example-test".into(),
        };
        let digest = [7; 32];
        let record = |name: &str, action: AcmeAction, digest: [u8; 32]| {
            let entry = AcmeEntry { action, digest };
            store
                .record_acme(&id(name), &origin, name, &entry, &txt(name), 100)
                .unwrap()
        };
        let held = |name: &str| store.acme_entry(&id(name)).unwrap().unwrap().1;
        let removal = |add: &str| AcmeAction::Remove { add: id(add) };
        for add in ["a1", "a2", "a3", "a4", "a5"] {
            assert_eq!(record(add, AcmeAction::Add, digest), Outcome::Recorded(()));
            assert!(held(add), "{add}");
        }
        store.fail_unwritten(&id("a5"), "refused", 105).unwrap();
        assert!(!held("a5"), "an add that failed wrote nothing");
        record("a6", AcmeAction::Add, digest);
        store
            .set_state(&id("a6"), CommandState::Failed, Some("place held"), 105)
            .unwrap();
        assert!(held("a6"), "a failure of another kind keeps the add");
        record("r6", removal("a6"), digest);
        store.fail_unwritten(&id("r6"), "discarded", 106).unwrap();
        assert!(held("a6"), "a removal that wrote nothing keeps its add");
        let (row, entry) = store.acme_row(&id("r6")).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
        assert_eq!(entry.unwrap().action, removal("a6"));
        record_plain(&store, "plain");
        assert_eq!(store.acme_row(&id("plain")).unwrap().unwrap().1, None);
        assert_eq!(store.acme_row(&id("nobody")).unwrap(), None);
        assert!(matches!(
            record("a1", AcmeAction::Add, digest),
            Outcome::AlreadyRecorded(_)
        ));
        assert_eq!(
            store.acme_entry(&id("a1")).unwrap().unwrap().0,
            AcmeEntry {
                action: AcmeAction::Add,
                digest
            }
        );
        assert_eq!(store.acme_entry(&id("nobody")).unwrap(), None);

        // Applied: the finish in the journal lets the add go.
        record("r1", removal("a1"), digest);
        let place = JournalPlace {
            journal: [1; 16],
            sequence: 1,
        };
        store
            .finish_in_journals(&id("r1"), CommandState::Activated, None, 110, &[place])
            .unwrap();
        assert!(!held("a1"));
        // Gone: a removal that finds nothing is activated with no place, and lets its add go.
        record("r2", removal("a2"), digest);
        store
            .set_state(&id("r2"), CommandState::Activated, None, 110)
            .unwrap();
        assert!(!held("a2"));
        // Refused, to try again: the add stays. Refused for good: it goes.
        record("r3", removal("a3"), digest);
        store
            .set_state(&id("r3"), CommandState::Failed, Some("frozen"), 110)
            .unwrap();
        assert!(held("a3"));
        record("r3b", removal("a3"), digest);
        store.fail_releasing(&id("r3b"), "not held", 120).unwrap();
        assert!(!held("a3"));
        assert_eq!(
            store.get(&id("r3b")).unwrap().unwrap().state,
            CommandState::Failed
        );
        // Another digest lets nothing go, applied or refused.
        record("r4", removal("a4"), [8; 32]);
        store
            .set_state(&id("r4"), CommandState::Activated, None, 110)
            .unwrap();
        record("r4b", removal("a4"), [8; 32]);
        store.fail_releasing(&id("r4b"), "not proved", 120).unwrap();
        assert!(held("a4"));

        // A commit that cannot let the add go keeps the removal received, and the add held.
        record("r5", removal("a4"), digest);
        store
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_release BEFORE UPDATE ON acme_records \
                 BEGIN SELECT RAISE(ABORT, 'no release'); END;",
            )
            .unwrap();
        assert!(
            store
                .set_state(&id("r5"), CommandState::Activated, None, 130)
                .is_err()
        );
        assert!(store.fail_releasing(&id("r5"), "not held", 130).is_err());
        assert_eq!(
            store.get(&id("r5")).unwrap().unwrap().state,
            CommandState::Received
        );
        assert!(held("a4"));
        // The row of a command with an entry is not deleted.
        assert!(
            store
                .lock_for_tests()
                .execute("DELETE FROM commands WHERE id = 'a1'", [])
                .is_err()
        );
    }

    /// The record in words of the command `name`.
    fn txt(name: &str) -> AcmeTxt {
        AcmeTxt {
            zone: "example-test".into(),
            owner: "_acme-challenge.example.test.".into(),
            value: format!("value-{name}"),
        }
    }

    /// The held adds give their records in words, in the order of their rows: held alone, applied
    /// or received, so not one that failed with nothing written, or that its removal let go, each
    /// with its state. A row from before migration 8 gives no words, and a row with a part of them
    /// is damage.
    #[test]
    fn the_held_adds_give_their_records_in_words() {
        let (_dir, store) = store();
        let origin = ChangeOrigin::Acme {
            zone: "example-test".into(),
        };
        let add = AcmeEntry {
            action: AcmeAction::Add,
            digest: [7; 32],
        };
        for (name, at) in [
            ("b", 100),
            ("a", 110),
            ("c", 115),
            ("received", 120),
            ("failed", 130),
        ] {
            store
                .record_acme(&id(name), &origin, name, &add, &txt(name), at)
                .unwrap();
        }
        for name in ["a", "b", "c"] {
            store
                .set_state(&id(name), CommandState::Activated, None, 140)
                .unwrap();
        }
        store.fail_unwritten(&id("failed"), "refused", 140).unwrap();
        // A removal that is received keeps its add, and one that settled lets its add go.
        for (removal, of) in [("r", "a"), ("s", "c")] {
            let entry = AcmeEntry {
                action: AcmeAction::Remove { add: id(of) },
                digest: [7; 32],
            };
            store
                .record_acme(&id(removal), &origin, removal, &entry, &txt(removal), 150)
                .unwrap();
        }
        store
            .set_state(&id("s"), CommandState::Activated, None, 160)
            .unwrap();
        let held = store.held_adds().unwrap();
        let words = |name: &str, state| HeldAdd {
            id: id(name),
            state,
            record: Some(txt(name)),
        };
        let activated = CommandState::Activated;
        assert_eq!(
            held,
            [
                words("b", activated),
                words("a", activated),
                words("received", CommandState::Received)
            ]
        );
        store
            .lock_for_tests()
            .execute(
                "UPDATE acme_records SET value = NULL WHERE command = 'b'",
                [],
            )
            .unwrap();
        assert!(store.held_adds().is_err(), "a part of the words alone");
        store
            .lock_for_tests()
            .execute(
                "UPDATE acme_records SET zone = NULL, owner = NULL WHERE command = 'b'",
                [],
            )
            .unwrap();
        let held = store.held_adds().unwrap();
        assert_eq!((&held[0].id, &held[0].record), (&id("b"), &None));
    }

    /// Record `name` as a change of a zone of no ACME record.
    fn record_plain(store: &ControlStore, name: &str) {
        let origin = ChangeOrigin::DynamicUpdate {
            zone: "example-test".into(),
        };
        store
            .record_without_revision(&id(name), &origin, name, &["example-test"], 100)
            .unwrap();
    }

    /// The witness of a place raises the highest sequence of its journal and never lowers it.
    #[test]
    fn the_witness_of_a_place_raises_the_highest_sequence_alone() {
        let (_dir, store) = store();
        let journal = [7; 16];
        assert_eq!(store.highest_sequence(journal).unwrap(), None);
        store
            .record_highest(JournalPlace {
                journal,
                sequence: 2,
            })
            .unwrap();
        store
            .record_highest(JournalPlace {
                journal,
                sequence: 1,
            })
            .unwrap();
        assert_eq!(store.highest_sequence(journal).unwrap(), Some(2));
    }

    fn store() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        (dir, store)
    }

    /// A staged command at revision 1, whose generation is `generation`.
    fn staged(store: &ControlStore, generation: &[u8]) {
        assert_eq!(
            revision(store.record(&id("c1"), &api(), "one", 100).unwrap()),
            1
        );
        store.stage(&id("c1"), generation).unwrap();
    }

    /// One entry as [`entries`] keeps it: its name, its bytes, its size, its mode, its owner and
    /// its two times of change.
    type Entry = (String, Vec<u8>, u64, u32, u32, i64, i64);

    /// Every entry of a directory with its bytes, its size, its mode, its owner and its times of
    /// change, which a read must leave as they were. The time of the last read is left out.
    fn entries(dir: &Path) -> Vec<Entry> {
        use std::os::unix::fs::MetadataExt as _;
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
                let bytes = std::fs::read(entry.path()).unwrap_or_default();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    bytes,
                    metadata.len(),
                    metadata.mode(),
                    metadata.uid(),
                    metadata.mtime_nsec() + metadata.mtime() * 1_000_000_000,
                    metadata.ctime_nsec() + metadata.ctime() * 1_000_000_000,
                )
            })
            .collect();
        all.sort();
        all
    }

    /// Under the lock, the record reads as an immutable file: the row reads, no file is made or
    /// changed, and a write through the store fails.
    #[test]
    fn a_locked_read_makes_no_file() {
        let (dir, store) = store();
        staged(&store, b"generation one");
        drop(store);
        let before = entries(dir.path());
        let read = ControlStore::open_read_only(dir.path()).unwrap();
        let row = read.by_revision(1).unwrap().expect("the row");
        assert_eq!(row.generation.as_deref(), Some(&b"generation one"[..]));
        assert!(
            read.record(&id("c2"), &api(), "two", 120).is_err(),
            "a write"
        );
        drop(read);
        assert_eq!(
            entries(dir.path()),
            before,
            "the read changed the state root"
        );
    }

    /// A read of the ledger needs the newest schema: an older one is refused with what to do,
    /// and a newer one is refused. A missing record is refused and stays missing, and one that
    /// this user cannot read is refused with the user to run as.
    #[test]
    fn a_read_of_the_ledger_needs_the_newest_schema() {
        use std::os::unix::fs::PermissionsExt as _;
        let known = MIGRATIONS.iter().map(|m| m.version).max().unwrap();
        for (version, word) in [
            (known - 1, "Restart the server"),
            (known + 1, "this build knows"),
        ] {
            let (dir, store) = store();
            store
                .lock_for_tests()
                .execute("UPDATE schema_version SET version = ?1", params![version])
                .unwrap();
            drop(store);
            let before = entries(dir.path());
            let Err(refused) = ControlStore::open_read_only(dir.path()) else {
                panic!("schema {version}");
            };
            assert!(refused.to_string().contains(word), "{refused}");
            assert_eq!(entries(dir.path()), before);
        }
        let dir = tempfile::tempdir().unwrap();
        let Err(missing) = ControlStore::open_read_only(dir.path()) else {
            panic!("a missing record");
        };
        assert!(missing.to_string().contains("does not exist"), "{missing}");
        assert!(!dir.path().join(FILE).exists(), "the read made a database");
        let (dir, store) = store();
        drop(store);
        let path = dir.path().join(FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process that reads every file, as root does, cannot test this.
        if std::fs::File::open(&path).is_err() {
            let Err(refused) = ControlStore::open_read_only(dir.path()) else {
                panic!("an unreadable record opened");
            };
            assert!(
                refused.to_string().contains("the user of the server"),
                "{refused}"
            );
        }
    }

    /// A log that a server which crashed left, the database and its `-wal` with no `-shm`, is
    /// refused under the lock, because only an owner folds it in, and the read changes no file.
    /// The next owner reads the row from it.
    #[test]
    fn a_log_that_a_crash_left_is_refused_and_kept() {
        let (dir, store) = store();
        store
            .lock_for_tests()
            .execute_batch("PRAGMA wal_autocheckpoint = 0")
            .unwrap();
        staged(&store, b"generation one");
        let crashed = tempfile::tempdir().unwrap();
        for side in ["", "-wal"] {
            std::fs::copy(
                dir.path().join(format!("{FILE}{side}")),
                crashed.path().join(format!("{FILE}{side}")),
            )
            .unwrap();
        }
        drop(store);
        let wal = crashed.path().join(format!("{FILE}-wal"));
        assert!(
            std::fs::metadata(&wal).unwrap().len() > 0,
            "the log is empty"
        );
        let before = entries(crashed.path());
        let Err(refused) = ControlStore::open_read_only(crashed.path()) else {
            panic!("a log that a crash left");
        };
        assert!(
            refused.to_string().contains("Start the server once"),
            "{refused}"
        );
        assert_eq!(
            entries(crashed.path()),
            before,
            "the read changed the state root"
        );
        let owner = ControlStore::open(crashed.path()).unwrap();
        assert!(
            owner.by_revision(1).unwrap().is_some(),
            "the owner reads the log"
        );
    }

    fn id(text: &str) -> CommandId {
        CommandId::new(text).expect("a test identifier is not empty")
    }

    /// The newest attempt of an identifier decides what a repeat gets (ADR-200). A refusal is
    /// the answer unless the caller asks for a new attempt, a row that landed or that has not
    /// settled is always the answer, and a new attempt takes the revision in its name.
    #[test]
    fn the_newest_attempt_decides() {
        let (_dir, store) = store();
        let base = id("api:0a1b");
        let recorded = |outcome: Outcome<Attempt>| match outcome {
            Outcome::Recorded(attempt) => attempt,
            Outcome::AlreadyRecorded(row) => panic!("answered with {row:?}"),
        };
        let answered = |outcome: Outcome<Attempt>| match outcome {
            Outcome::AlreadyRecorded(row) => row,
            Outcome::Recorded(attempt) => panic!("recorded {attempt:?}"),
        };

        let first = recorded(
            store
                .record_attempt(&base, &api(), "x", Again::Always, 100)
                .unwrap(),
        );
        assert_eq!(
            first,
            Attempt {
                id: base.clone(),
                revision: 1
            }
        );
        // Not settled: joined, whatever is asked.
        assert_eq!(
            answered(
                store
                    .record_attempt(&base, &api(), "x", Again::Always, 110)
                    .unwrap()
            )
            .id,
            base
        );
        store
            .set_state(&base, CommandState::Failed, Some("busy"), 120)
            .unwrap();

        // Refused: the answer, unless a new attempt is asked for.
        let row = answered(
            store
                .record_attempt(&base, &api(), "x", Again::Never, 130)
                .unwrap(),
        );
        assert_eq!(
            (row.id.clone(), row.state),
            (base.clone(), CommandState::Failed)
        );
        assert!(matches!(
            store.record(&base, &api(), "x", 135).unwrap(),
            Outcome::AlreadyRecorded(_)
        ));
        // An unrelated command takes a number between.
        assert_eq!(
            revision(store.record(&id("other"), &api(), "y", 140).unwrap()),
            2
        );
        let second = recorded(
            store
                .record_attempt(&base, &api(), "x", Again::Always, 150)
                .unwrap(),
        );
        assert_eq!(
            second,
            Attempt {
                id: id("api:0a1b#3"),
                revision: 3
            }
        );

        // The newest attempt answers now, and a lookup by the base finds it.
        assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, second.id);
        store
            .set_state(&second.id, CommandState::Activated, None, 160)
            .unwrap();
        for again in [Again::Never, Again::Always, Again::Below(9)] {
            let row = answered(
                store
                    .record_attempt(&base, &api(), "x", again, 170)
                    .unwrap(),
            );
            assert_eq!(
                (row.id, row.state),
                (second.id.clone(), CommandState::Activated),
                "{again:?}"
            );
        }
        // A name that only starts like the base is no attempt of it.
        assert_eq!(
            revision(store.record(&id("api:0a1bc"), &api(), "z", 180).unwrap()),
            4
        );
        assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, second.id);
    }

    /// [`Again::Below`] judges a refused identifier again while fewer attempts than its number
    /// were refused, and then answers with the newest refusal.
    #[test]
    fn a_bounded_retry_stops_at_its_number() {
        let (_dir, store) = store();
        let base = id("fs:77");
        let mut names = Vec::new();
        for at in 0..5_i64 {
            match store
                .record_attempt(
                    &base,
                    &ChangeOrigin::Filesystem,
                    "x",
                    Again::Below(3),
                    at * 10,
                )
                .unwrap()
            {
                Outcome::Recorded(attempt) => {
                    store
                        .set_state(&attempt.id, CommandState::Failed, Some("busy"), at * 10 + 1)
                        .unwrap();
                    names.push(attempt.id);
                }
                Outcome::AlreadyRecorded(row) => {
                    assert_eq!(row.id, names[names.len() - 1], "not the newest refusal");
                }
            }
        }
        assert_eq!(names, [id("fs:77"), id("fs:77#2"), id("fs:77#3")]);
    }

    /// The lookup of an id with many refused attempts reads their names and states only, and the
    /// newest in full. An old attempt that does not read in full stops neither the next attempt
    /// nor the answer of the newest. Review DI-A01 found every attempt read in full, `changes`
    /// included, inside the transaction of the record.
    #[test]
    fn many_attempts_are_read_by_name_and_state() {
        let (_dir, store) = store();
        let base = id("api:many");
        let mut newest = base.clone();
        for at in 0..50_i64 {
            let Outcome::Recorded(attempt) = store
                .record_attempt(&base, &api(), "x", Again::Always, at)
                .unwrap()
            else {
                panic!("answered at {at}");
            };
            store
                .set_state(&attempt.id, CommandState::Failed, Some("busy"), at)
                .unwrap();
            newest = attempt.id;
        }
        store
            .lock_for_tests()
            .execute(
                "UPDATE commands SET origin = 'martian' WHERE id = ?1",
                params![base.as_str()],
            )
            .unwrap();
        assert!(store.get(&base).is_err(), "the oldest row reads in full");

        assert_eq!(store.newest_attempt(&base).unwrap().unwrap().id, newest);
        let Outcome::Recorded(next) = store
            .record_attempt(&base, &api(), "x", Again::Always, 60)
            .unwrap()
        else {
            panic!("answered");
        };
        assert_eq!(next.revision, 51);
        assert!(matches!(
            store.record_attempt(&base, &api(), "x", Again::Below(60), 70).unwrap(),
            Outcome::AlreadyRecorded(row) if row.id == next.id
        ));
    }

    /// A chosen identifier cannot hold `#`, which ends the name of an attempt, so it can never read
    /// as an attempt of another command. Review DI-A06.
    #[test]
    fn a_chosen_identifier_holds_no_hash() {
        let (_dir, store) = store();
        assert!(
            store.record(&id("api:a#2"), &api(), "x", 100).is_err(),
            "the name of an attempt was recorded as chosen"
        );
        // A `#` that no digits follow is no identifier at all (decision 490).
        for chosen in ["plain#", "#"] {
            assert!(CommandId::new(chosen).is_none(), "{chosen}");
        }
        assert_eq!(store.next_revision().unwrap(), 1, "something was written");
    }

    /// A name with no room for the number of an attempt is refused, and nothing is written.
    #[test]
    fn an_attempt_past_the_limit_of_a_name_is_refused() {
        let (_dir, store) = store();
        let base = id(&"x".repeat(CommandId::MAX_LEN - 1));
        store.record(&base, &api(), "x", 100).unwrap();
        store
            .set_state(&base, CommandState::Failed, Some("busy"), 110)
            .unwrap();
        assert!(
            store
                .record_attempt(&base, &api(), "x", Again::Always, 120)
                .is_err()
        );
        assert_eq!(store.next_revision().unwrap(), 2);
    }

    /// A command that makes no revision leaves the numbers of the others alone, answers a repeat
    /// with its row, and finishes in its journal like any other.
    #[test]
    fn a_command_without_a_revision_takes_no_number() {
        let (_dir, store) = store();
        assert_eq!(
            revision(store.record(&id("c1"), &api(), "one", 100).unwrap()),
            1
        );
        let update = ChangeOrigin::DynamicUpdate {
            zone: "home-arpa".into(),
        };
        assert_eq!(
            store
                .record_without_revision(&id("u1"), &update, "update", &["example-test"], 110)
                .unwrap(),
            Outcome::Recorded(())
        );
        assert_eq!(
            revision(store.record(&id("c2"), &api(), "two", 120).unwrap()),
            2
        );

        let Outcome::AlreadyRecorded(again) = store
            .record_without_revision(&id("u1"), &update, "update", &["example-test"], 130)
            .unwrap()
        else {
            panic!("recorded before");
        };
        assert_eq!(again.revision, None);
        assert_eq!(again.state, CommandState::Received);
        assert_eq!(again.received_at, 110);
        assert_eq!(store.by_revision(2).unwrap().unwrap().id, id("c2"));

        let place = JournalPlace {
            journal: [7; 16],
            sequence: 1,
        };
        store
            .finish_in_journals(&id("u1"), CommandState::Activated, None, 140, &[place])
            .unwrap();
        assert_eq!(store.places_of(&id("u1")).unwrap(), [place]);
        let row = store.get(&id("u1")).unwrap().unwrap();
        assert_eq!((row.revision, row.state), (None, CommandState::Activated));

        // The audit leaves out an RFC 2136 update and keeps a change of records through the API,
        // and a move of the serial witness, which the operator reads as the history of a serial
        // (W8-008). The last failure is a change of the configuration, so it is none of them.
        store
            .record_without_revision(&id("u2"), &update, "refused", &["example-test"], 150)
            .unwrap();
        store
            .set_state(&id("u2"), CommandState::Failed, Some("refused"), 160)
            .unwrap();
        store
            .record_without_revision(&id("a1"), &api(), "add a record", &["example-test"], 170)
            .unwrap();
        store
            .set_state(&id("a1"), CommandState::Failed, Some("refused"), 180)
            .unwrap();
        let moved = ChangeOrigin::Witness {
            zone: "example-test".into(),
        };
        store
            .record_without_revision(&id("w1"), &moved, "move the serial", &["example-test"], 175)
            .unwrap();
        // A command of the origin of an update that makes a revision, as the checkpoint of a zone
        // does, is a change of the configuration, and the audit keeps it.
        assert_eq!(
            revision(store.record(&id("k1"), &update, "checkpoint", 190).unwrap()),
            3
        );
        let audit: Vec<(CommandId, Option<u64>)> = store
            .audit(0, 10)
            .unwrap()
            .into_iter()
            .map(|row| (row.id, row.revision))
            .collect();
        assert_eq!(
            audit,
            [
                (id("k1"), Some(3)),
                (id("w1"), None),
                (id("a1"), None),
                (id("c2"), Some(2)),
                (id("c1"), Some(1))
            ]
        );
        assert!(store.last_failure().unwrap().is_none());
        let revisions: Vec<CommandId> = store
            .revisions(None, 2)
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(revisions, [id("k1"), id("c2")], "filtered before the limit");
        let below = |before: u64| -> Vec<CommandId> {
            store
                .revisions(Some(before), 10)
                .unwrap()
                .into_iter()
                .map(|row| row.id)
                .collect()
        };
        // The page below a revision holds the smaller ones alone, the row of updates still left
        // out. Control: the page below a number past every revision is the first page.
        assert_eq!(below(3), [id("c2"), id("c1")]);
        assert_eq!(below(2), [id("c1")]);
        assert_eq!(below(1), Vec::<CommandId>::new());
        assert_eq!(below(u64::MAX), [id("k1"), id("c2"), id("c1")]);
    }

    /// Migration 3 makes the table of commands again. Every row keeps its revision, and every
    /// place in a journal stays with its command.
    #[test]
    fn migration_3_keeps_every_command_and_its_places() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..2]).unwrap();
        connection
            .execute_batch(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                   VALUES ('c7', 7, 'filesystem', 'seven', 'activated', 70);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('c7', zeroblob(16), 3);",
            )
            .unwrap();
        drop(connection);

        let store = ControlStore::open(dir.path()).unwrap();
        let row = store.by_revision(7).unwrap().expect("the row moved across");
        assert_eq!((row.id, row.revision), (id("c7"), Some(7)));
        assert_eq!(
            store.places_of(&id("c7")).unwrap(),
            [JournalPlace {
                journal: [0; 16],
                sequence: 3
            }]
        );
        assert_eq!(
            revision(store.record(&id("c8"), &api(), "eight", 80).unwrap()),
            8
        );

        // `UNIQUE` and the cascade came across with the table.
        let connection = store.lock();
        assert!(
            connection
                .execute(
                    "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                   VALUES ('again', 7, 'filesystem', 'seven', 'activated', 90)",
                    [],
                )
                .is_err()
        );
        connection
            .execute("DELETE FROM commands WHERE id = 'c7'", [])
            .unwrap();
        let places: i64 = connection
            .query_row("SELECT COUNT(*) FROM journal_places", [], |row| row.get(0))
            .unwrap();
        assert_eq!(places, 0, "the places go with their command");
    }

    /// Recovery reads the configuration commands in the order of their revisions, whatever the
    /// clock said when each arrived, and the commands without a revision after them.
    #[test]
    fn unfinished_commands_come_in_the_order_of_their_revisions() {
        let (_dir, store) = store();
        let update = ChangeOrigin::DynamicUpdate {
            zone: "home-arpa".into(),
        };
        store
            .record_without_revision(&id("u1"), &update, "update", &["example-test"], 10)
            .unwrap();
        // The clock stepped back between the two changes.
        store.record(&id("c1"), &api(), "one", 300).unwrap();
        store.record(&id("c2"), &api(), "two", 200).unwrap();
        let order: Vec<CommandId> = store
            .unfinished()
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(order, [id("c1"), id("c2"), id("u1")]);
    }

    /// The audit, the revisions and the last failure each read an index, so rows of updates cost
    /// them nothing. SQLite takes a partial index only where the query names its condition.
    #[test]
    fn the_audit_the_revisions_and_the_last_failure_read_their_indexes() {
        let (_dir, store) = store();
        let connection = store.lock();
        let plan = |query: &str, values: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            connection
                .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
                .unwrap()
                .query_map(values, |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let audit = plan(AUDIT, &[&0, &10]);
        assert!(
            audit.iter().any(|step| step.contains("commands_audit")),
            "{audit:?}"
        );
        let revisions = plan(REVISIONS, &[&10]);
        assert!(
            revisions
                .iter()
                .any(|step| step.contains("sqlite_autoindex_commands_2")),
            "{revisions:?}"
        );
        let failure = plan(LAST_FAILURE, &[&"failed"]);
        assert!(
            failure
                .iter()
                .any(|step| step.contains("commands_refused_changes")),
            "{failure:?}"
        );
    }

    fn api() -> ChangeOrigin {
        ChangeOrigin::Api {
            user: "dfisenko".into(),
        }
    }

    fn revision(outcome: Outcome) -> u64 {
        match outcome {
            Outcome::Recorded(revision) => revision,
            Outcome::AlreadyRecorded(recorded) => {
                panic!(
                    "expected a new record, got revision {:?}",
                    recorded.revision
                )
            }
        }
    }

    fn place(journal: u8, sequence: u64) -> JournalPlace {
        JournalPlace {
            journal: [journal; 16],
            sequence,
        }
    }

    /// A command finishes with its places in one write, a command can hold places in several
    /// journals, and the highest sequence of each journal is the highest place recorded in it.
    #[test]
    fn a_command_finishes_with_its_places() {
        let (_dir, store) = store();
        let cases = [
            ("a", vec![place(1, 7)]),
            ("b", vec![place(1, 9), place(2, 40)]),
            ("c", vec![]),
        ];
        for (name, places) in &cases {
            store.record(&id(name), &api(), "an update", 1).unwrap();
            store
                .finish_in_journals(&id(name), CommandState::Activated, None, 2, places)
                .unwrap();
        }
        assert_eq!(
            store.places_of(&id("b")).unwrap(),
            [place(1, 9), place(2, 40)]
        );
        assert!(store.places_of(&id("c")).unwrap().is_empty());
        assert_eq!(
            store.get(&id("a")).unwrap().unwrap().state,
            CommandState::Activated
        );
        assert_eq!(store.get(&id("a")).unwrap().unwrap().finished_at, Some(2));
        assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));
        assert_eq!(store.highest_sequence([2; 16]).unwrap(), Some(40));
        assert_eq!(store.highest_sequence([3; 16]).unwrap(), None);
    }

    /// A place that another command holds is refused, and nothing of that write lands: neither the
    /// state nor any place. A command finishes once. A lower place never lowers the highest
    /// sequence.
    #[test]
    fn a_place_is_held_once() {
        let (_dir, store) = store();
        for name in ["a", "b", "c"] {
            store.record(&id(name), &api(), "an update", 1).unwrap();
        }
        store
            .finish_in_journals(&id("a"), CommandState::Activated, None, 2, &[place(1, 9)])
            .unwrap();
        let refused = store.finish_in_journals(
            &id("b"),
            CommandState::Activated,
            None,
            3,
            &[place(1, 10), place(1, 9)],
        );
        assert!(refused.is_err());
        assert_eq!(
            store.get(&id("b")).unwrap().unwrap().state,
            CommandState::Received
        );
        assert!(
            store.places_of(&id("b")).unwrap().is_empty(),
            "nothing of it landed"
        );
        assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));

        let again =
            store.finish_in_journals(&id("a"), CommandState::Failed, None, 4, &[place(1, 11)]);
        assert!(again.is_err(), "a command finishes once");
        assert_eq!(store.places_of(&id("a")).unwrap(), [place(1, 9)]);
        assert_eq!(
            store.get(&id("a")).unwrap().unwrap().state,
            CommandState::Activated
        );

        store
            .finish_in_journals(&id("c"), CommandState::Activated, None, 3, &[place(1, 4)])
            .unwrap();
        assert_eq!(
            store.highest_sequence([1; 16]).unwrap(),
            Some(9),
            "never lowered"
        );
    }

    /// The places of a command go with it, and the highest sequence of its journal stays.
    #[test]
    fn the_highest_outlives_the_command() {
        let (_dir, store) = store();
        store.record(&id("a"), &api(), "an update", 1).unwrap();
        store
            .finish_in_journals(&id("a"), CommandState::Activated, None, 2, &[place(1, 9)])
            .unwrap();
        store
            .lock_for_tests()
            .execute("DELETE FROM commands WHERE id = 'a'", [])
            .unwrap();
        assert!(store.places_of(&id("a")).unwrap().is_empty());
        assert_eq!(store.highest_sequence([1; 16]).unwrap(), Some(9));
    }

    /// A state a command does not finish in, an unknown command, and a sequence past what the
    /// ledger holds are refused before anything is written.
    #[test]
    fn a_finish_that_cannot_be_written_is_refused() {
        let (_dir, store) = store();
        store.record(&id("a"), &api(), "an update", 1).unwrap();
        for state in [CommandState::Received, CommandState::Staged] {
            assert!(
                store
                    .finish_in_journals(&id("a"), state, None, 2, &[place(1, 1)])
                    .is_err()
            );
        }
        let past = place(1, u64::MAX);
        assert!(
            store
                .finish_in_journals(&id("a"), CommandState::Activated, None, 2, &[past])
                .is_err()
        );
        assert_eq!(
            store.get(&id("a")).unwrap().unwrap().state,
            CommandState::Received
        );
        assert!(
            store
                .finish_in_journals(
                    &id("nothing"),
                    CommandState::Activated,
                    None,
                    2,
                    &[place(1, 1)]
                )
                .is_err()
        );
        assert_eq!(store.highest_sequence([1; 16]).unwrap(), None);
    }

    /// The ledger refuses a row this build would not write: a journal id of another length, of
    /// another type or missing, and a sequence that is negative or not an integer.
    #[test]
    fn the_tables_refuse_a_broken_place() {
        let (_dir, store) = store();
        store.record(&id("a"), &api(), "an update", 1).unwrap();
        let connection = store.lock_for_tests();
        let good = "x'01010101010101010101010101010101'";
        for statement in [
            format!("INSERT INTO journal_places VALUES ('a', {good}, 1)"),
            format!("INSERT INTO journal_highest VALUES ({good}, 1)"),
            format!("INSERT INTO journal_first_revision VALUES ({good}, 1)"),
        ] {
            connection
                .execute(&statement, [])
                .expect("a row this build writes");
        }
        for statement in [
            "INSERT INTO journal_places VALUES ('a', x'0102', 2)",
            "INSERT INTO journal_places VALUES ('a', x'01010101010101010101010101010101', -1)",
            "INSERT INTO journal_highest VALUES (x'0102', 1)",
            "INSERT INTO journal_highest VALUES (x'01010101010101010101010101010101', -1)",
            "INSERT INTO journal_highest VALUES (NULL, 1)",
            "INSERT INTO journal_places VALUES ('a', '0123456789abcdef', 1)",
            "INSERT INTO journal_places VALUES ('a', x'01010101010101010101010101010101', 1.5)",
            "INSERT INTO journal_highest VALUES (x'01010101010101010101010101010101', 'x')",
            "INSERT INTO journal_first_revision VALUES (x'0102', 1)",
            "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', 0)",
            "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', NULL)",
            "INSERT INTO journal_first_revision VALUES (x'02020202020202020202020202020202', 'x')",
        ] {
            assert!(connection.execute(statement, []).is_err(), "{statement}");
        }
    }

    /// The first revision recorded for a journal stays, because a second record of the id is
    /// refused. A journal with no record reads as `None`, and a revision outside the range writes
    /// neither row.
    #[test]
    fn the_first_revision_of_a_journal_stays() {
        let (_dir, store) = store();
        assert_eq!(store.first_revision([1; 16]).unwrap(), None);
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 4)
            .unwrap();
        store
            .record_journal([2; 16], "a-test", 0, [0; 32], 7)
            .unwrap();
        assert!(matches!(
            store.record_journal([1; 16], "a-test", 0, [0; 32], 9),
            Err(StoreError::Refused { .. })
        ));
        assert_eq!(store.first_revision([1; 16]).unwrap(), Some(4));
        assert_eq!(store.first_revision([2; 16]).unwrap(), Some(7));
        for revision in [u64::MAX, 0] {
            assert!(matches!(
                store.record_journal([3; 16], "a-test", 0, [0; 32], revision),
                Err(StoreError::Refused { .. })
            ));
        }
        assert_eq!(store.first_revision([3; 16]).unwrap(), None);
        assert_eq!(store.journal([3; 16]).unwrap(), None);
    }

    #[test]
    fn a_fresh_database_has_no_commands() {
        let (_dir, store) = store();
        assert!(store.audit(0, 100).unwrap().is_empty());
        assert!(store.unfinished().unwrap().is_empty());
        assert!(store.get(&id("nothing")).unwrap().is_none());
    }

    /// Revisions go up, one per command, and start at one so that zero can mean
    /// "no revision yet" everywhere else.
    #[test]
    fn every_command_gets_the_next_revision() {
        let (_dir, store) = store();
        for expected in 1..=5 {
            // The number that the record gives, read before it and written nowhere.
            assert_eq!(store.next_revision().unwrap(), expected);
            assert_eq!(store.next_revision().unwrap(), expected);
            let outcome = store
                .record(&id(&format!("c{expected}")), &api(), "set a thing", 100)
                .unwrap();
            assert_eq!(revision(outcome), expected);
        }
    }

    /// The identifier is what makes a retry safe. A repeated one writes nothing
    /// and answers with what happened the first time.
    #[test]
    fn a_repeated_identifier_records_once_and_answers_the_same() {
        let (_dir, store) = store();
        let first = revision(store.record(&id("c1"), &api(), "set a thing", 100).unwrap());
        store
            .set_state(&id("c1"), CommandState::Activated, None, 101)
            .unwrap();

        let again = store.record(&id("c1"), &api(), "set a thing", 200).unwrap();
        match again {
            Outcome::AlreadyRecorded(recorded) => {
                assert_eq!(recorded.revision, Some(first));
                assert_eq!(recorded.state, CommandState::Activated);
                assert_eq!(recorded.received_at, 100, "the retry rewrote the time");
            }
            Outcome::Recorded(revision) => panic!("it applied twice, as revision {revision}"),
        }

        // And no second revision was allocated.
        let next = revision(store.record(&id("c2"), &api(), "another", 300).unwrap());
        assert_eq!(next, first + 1);
    }

    /// A command walks through its states, and the finishing time is written
    /// only when it finishes.
    #[test]
    fn a_command_records_where_it_got_to() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "set a thing", 100).unwrap();

        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Received);
        assert_eq!(recorded.finished_at, None);

        store.stage(&id("c1"), b"what was staged").unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Staged);
        assert_eq!(
            recorded.finished_at, None,
            "staged is not finished, so it must not be stamped"
        );

        store
            .set_state(&id("c1"), CommandState::Activated, None, 102)
            .unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Activated);
        assert_eq!(recorded.finished_at, Some(102));
    }

    /// A refusal is written down like a success. A log holding only what worked
    /// cannot answer "why did my change not happen".
    #[test]
    fn a_refusal_is_in_the_log_with_its_reason() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "set a thing", 100).unwrap();
        store
            .set_state(
                &id("c1"),
                CommandState::Failed,
                Some("cache_bytes is below 32768"),
                101,
            )
            .unwrap();

        let rows = store.audit(0, 100).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, CommandState::Failed);
        assert_eq!(
            rows[0].problem.as_deref(),
            Some("cache_bytes is below 32768")
        );
        assert_eq!(rows[0].finished_at, Some(101));
    }

    /// A restart reads what is unfinished. `activated` and `failed` are done
    /// and must not turn up.
    #[test]
    fn only_the_unfinished_commands_come_back_for_recovery() {
        let (_dir, store) = store();
        for (name, state) in [
            ("received", None),
            ("staged", Some(CommandState::Staged)),
            ("activated", Some(CommandState::Activated)),
            ("failed", Some(CommandState::Failed)),
        ] {
            store.record(&id(name), &api(), name, 100).unwrap();
            if let Some(state) = state {
                match state {
                    CommandState::Staged => store.stage(&id(name), b"staged").unwrap(),
                    other => store.set_state(&id(name), other, None, 101).unwrap(),
                }
            }
        }

        let unfinished: Vec<String> = store
            .unfinished()
            .unwrap()
            .into_iter()
            .map(|recorded| recorded.id.to_string())
            .collect();
        assert_eq!(unfinished, vec!["received", "staged"]);
    }

    /// A hand edit and an API edit are the same shape, differing in origin.
    #[test]
    fn a_hand_edit_and_an_api_edit_differ_only_in_origin() {
        let (_dir, store) = store();
        store
            .record(
                &id("by-hand"),
                &ChangeOrigin::Filesystem,
                "server.toml",
                100,
            )
            .unwrap();
        store
            .record(&id("by-api"), &api(), "server.toml", 100)
            .unwrap();
        for name in ["by-hand", "by-api"] {
            store
                .set_state(&id(name), CommandState::Activated, None, 101)
                .unwrap();
        }

        let hand = store.get(&id("by-hand")).unwrap().unwrap();
        let api_row = store.get(&id("by-api")).unwrap().unwrap();

        assert_eq!(hand.origin, ChangeOrigin::Filesystem);
        assert_eq!(
            api_row.origin,
            ChangeOrigin::Api {
                user: "dfisenko".into()
            }
        );
        assert_eq!(hand.summary, api_row.summary);
        assert_eq!(hand.state, api_row.state);
    }

    /// The audit trail is newest first and bounded, so a caller cannot ask for
    /// the whole history by accident.
    #[test]
    fn the_audit_trail_is_newest_first_and_bounded() {
        let (_dir, store) = store();
        for n in 1..=10 {
            store
                .record(&id(&format!("c{n}")), &api(), "a change", 100 + n)
                .unwrap();
        }

        let rows = store.audit(0, 3).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].received_at, 110);
        assert_eq!(rows[2].received_at, 108);

        // And `since` is a floor on the time.
        let recent = store.audit(108, 100).unwrap();
        assert_eq!(recent.len(), 3);
    }

    /// A row written by a version that knew more is a refusal, not a guess. An
    /// audit trail that quietly reads an unknown origin as something else is
    /// worse than one that stops.
    #[test]
    fn a_row_this_build_cannot_read_is_an_error_rather_than_a_guess() {
        let (dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        // What a newer build might have written.
        store
            .lock()
            .execute(
                "UPDATE commands SET origin = 'from-the-future' WHERE id = 'c1'",
                [],
            )
            .unwrap();

        let error = store.get(&id("c1")).expect_err("an unknown origin");
        assert!(error.to_string().contains("from-the-future"), "{error}");
        assert!(store.audit(0, 100).is_err());
        let _ = dir;
    }

    /// A row a newer build wrote is not walked past. Naming the states this
    /// build calls unfinished would skip it silently and leave half-done work
    /// on the disk; asking for everything that is not finished sends it to the
    /// decoder, which refuses it.
    #[test]
    fn a_state_this_build_does_not_know_is_not_treated_as_finished() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();
        store
            .lock()
            .execute(
                "UPDATE commands SET state = 'half-activated' WHERE id = 'c1'",
                [],
            )
            .unwrap();

        let error = store
            .unfinished()
            .expect_err("a state this build cannot read");
        assert!(error.to_string().contains("half-activated"), "{error}");
    }

    /// An audit limit is bounded. A `usize` reaching SQLite as a negative
    /// number meant no limit at all, which read the whole history while holding
    /// the writer's lock.
    #[test]
    fn the_audit_limit_cannot_become_no_limit() {
        let (_dir, store) = store();
        for n in 1..=20 {
            store
                .record(&id(&format!("c{n}")), &api(), "a change", 100)
                .unwrap();
        }

        assert!(store.audit(0, 0).unwrap().is_empty(), "zero is zero rows");
        assert_eq!(store.audit(0, 5).unwrap().len(), 5);
        // The value that used to arrive as -1, meaning everything.
        assert_eq!(store.audit(0, usize::MAX).unwrap().len(), 20);
    }

    /// Text a submitter chose is bounded rather than trusted.
    #[test]
    fn a_summary_and_a_reason_are_cut_rather_than_stored_whole() {
        let (_dir, store) = store();
        let huge = "x".repeat(MAX_TEXT * 3);
        store.record(&id("c1"), &api(), &huge, 100).unwrap();
        store
            .set_state(&id("c1"), CommandState::Failed, Some(&huge), 101)
            .unwrap();

        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.summary.len(), MAX_TEXT);
        assert_eq!(recorded.problem.unwrap().len(), MAX_TEXT);
    }

    /// Cutting happens on a character boundary, so a long name in another
    /// script does not become invalid text.
    #[test]
    fn cutting_text_does_not_split_a_character() {
        let text = "\u{4e2d}".repeat(MAX_TEXT);
        let cut = truncated(&text, MAX_TEXT);
        assert!(cut.len() <= MAX_TEXT);
        assert!(text.starts_with(&cut), "it cut somewhere else");
    }

    /// What was staged is bounded too, so a bug upstream cannot fill the
    /// database through one column.
    #[test]
    fn what_was_staged_is_bounded() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        let huge = vec![0u8; MAX_GENERATION_BYTES + 1];
        let error = store.stage(&id("c1"), &huge).expect_err("too large");
        assert!(error.to_string().contains("over the"), "{error}");

        // And the command did not move.
        assert_eq!(
            store.get(&id("c1")).unwrap().unwrap().state,
            CommandState::Received
        );
    }

    /// A record is written once: a second stage of the same command is refused and keeps the first
    /// record, and a command that is not there is refused too (ADR-099, ET1-004).
    #[test]
    fn a_record_is_written_once() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();
        store.stage(&id("c1"), b"the first").unwrap();
        let refused = store
            .stage(&id("c1"), b"the second")
            .expect_err("staged twice");
        assert!(refused.to_string().contains("written once"), "{refused}");
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.generation.as_deref(), Some(&b"the first"[..]));
        assert!(store.stage(&id("nothing"), b"a record").is_err());

        // A command that was refused is never staged, though it holds no record.
        store
            .record(&id("c2"), &api(), "a refused change", 100)
            .unwrap();
        store
            .set_state(&id("c2"), CommandState::Failed, Some("stale"), 101)
            .unwrap();
        assert!(store.stage(&id("c2"), b"a record").is_err());
        let refused = store.get(&id("c2")).unwrap().unwrap();
        assert_eq!(refused.state, CommandState::Failed);
        assert_eq!(refused.generation, None);
    }

    /// Two threads recording at once get two revisions, not one twice.
    ///
    /// One store, so one mutex and one connection. The number comes from the
    /// table inside the same transaction as the insert, and the lock is what
    /// makes the read and the write one step.
    #[test]
    fn two_threads_recording_at_once_get_different_revisions() {
        let (_dir, store) = store();
        let writers = 16;

        std::thread::scope(|scope| {
            for n in 0..writers {
                let store = &store;
                scope.spawn(move || {
                    store
                        .record(&id(&format!("c{n}")), &api(), "a change", 100)
                        .expect("recording failed under contention");
                });
            }
        });

        let mut revisions: Vec<u64> = store
            .audit(0, 100)
            .unwrap()
            .into_iter()
            .filter_map(|recorded| recorded.revision)
            .collect();
        revisions.sort_unstable();
        assert_eq!(
            revisions,
            (1..=writers as u64).collect::<Vec<_>>(),
            "two commands shared a revision, or one was skipped"
        );
    }

    /// A panic while a command is being recorded does not stop the next one.
    ///
    /// The lock is taken back rather than propagated: the database is not
    /// damaged by a panic elsewhere, and refusing every later write would turn
    /// one panic into a server that cannot record anything. The half-finished
    /// transaction is rolled back as its guard unwinds.
    #[test]
    fn a_panic_while_recording_does_not_poison_the_store() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = store.lock();
                    panic!("something went wrong holding the lock");
                })
                .join()
        });
        assert!(panicked.is_err(), "the thread did not panic");

        // The store still works, and the revision counter is where it was.
        let outcome = store.record(&id("c2"), &api(), "another", 200).unwrap();
        assert_eq!(revision(outcome), 2);
        assert_eq!(store.audit(0, 100).unwrap().len(), 2);
    }

    /// Moving a command that is not there is an error rather than a silent
    /// nothing, because the caller believed it had recorded one.
    #[test]
    fn setting_the_state_of_a_command_that_is_not_there_is_an_error() {
        let (_dir, store) = store();
        let error = store
            .set_state(&id("never-recorded"), CommandState::Activated, None, 100)
            .expect_err("there is no such command");
        assert!(error.to_string().contains("no such command"), "{error}");
    }

    /// The database survives being closed and opened, which is the whole point
    /// of it, and the revision counter carries on from where it was.
    #[test]
    fn everything_is_still_there_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = ControlStore::open(dir.path()).unwrap();
            store.record(&id("c1"), &api(), "a change", 100).unwrap();
            store.stage(&id("c1"), b"what was staged").unwrap();
        }

        let store = ControlStore::open(dir.path()).unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Staged);
        assert_eq!(recorded.revision, Some(1));
        assert_eq!(
            recorded.generation.as_deref(),
            Some(b"what was staged".as_slice()),
            "a restart cannot finish a staged command without what was staged"
        );

        let next = revision(store.record(&id("c2"), &api(), "another", 200).unwrap());
        assert_eq!(next, 2, "the revision counter restarted");
    }

    /// Migration 5 records each journal that the ledger saw before as in place, with base 0 and no
    /// zone, whichever of the three tables holds its id. It keeps every command. The rows take the
    /// order of their ids, and a journal recorded after them takes the next number.
    #[test]
    fn migration_5_records_the_journals_it_finds_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..4]).unwrap();
        // 03 has a place and a highest sequence, as `finish_in_journals` writes them. 04 has a
        // place and nothing else, as a hand edit leaves it.
        connection
            .execute_batch(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                   VALUES ('u1', 'filesystem', 'one', 'received', 70);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('u1', x'03030303030303030303030303030303', 3);
                 INSERT INTO journal_places (command, journal, sequence)
                   VALUES ('u1', x'04040404040404040404040404040404', 1);
                 INSERT INTO journal_highest (journal, sequence)
                   VALUES (x'01010101010101010101010101010101', 9);
                 INSERT INTO journal_highest (journal, sequence)
                   VALUES (x'03030303030303030303030303030303', 3);
                 INSERT INTO journal_first_revision (journal, revision)
                   VALUES (x'02020202020202020202020202020202', 1);",
            )
            .unwrap();
        drop(connection);

        let store = ControlStore::open(dir.path()).unwrap();
        let connection = store.lock();
        let mut statement = connection
            .prepare(
                "SELECT recorded, journal, zone, base, base_checksum, remake, in_place
                 FROM journals ORDER BY recorded",
            )
            .unwrap();
        #[allow(clippy::type_complexity)]
        let rows: Vec<(i64, Vec<u8>, Option<String>, i64, Vec<u8>, bool, bool)> = statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let expected: Vec<_> = [1u8, 2, 3, 4]
            .into_iter()
            .zip(1i64..)
            .map(|(last, number)| (number, vec![last; 16], None, 0, vec![0; 32], false, true))
            .collect();
        assert_eq!(rows, expected);
        drop(statement);
        connection
            .execute(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (zeroblob(16), 'a-test', 0, zeroblob(32), 0, 0)",
                [],
            )
            .unwrap();
        let next: i64 = connection
            .query_row("SELECT MAX(recorded) FROM journals", [], |row| row.get(0))
            .unwrap();
        assert_eq!(next, 5, "a new journal takes the next number");
        drop(connection);
        let row = store.get(&id("u1")).unwrap().unwrap();
        assert_eq!(row.summary, "one", "the command stayed");
        let places: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM journal_places", [], |row| row.get(0))
            .unwrap();
        assert_eq!(places, 2, "the places stayed");
    }

    /// The tables refuse a bad row on their own, so a later writer cannot record one. Each table
    /// first takes a good row, so that a refusal is the rule and not a missing table.
    #[test]
    fn the_tables_of_migration_5_hold_their_own_rules() {
        let (_dir, store) = store();
        let connection = store.lock();
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES ('u1', 'filesystem', 'one', 'received', 1)",
                [],
            )
            .unwrap();
        let id = |last: u8| format!("x'{}'", format!("{last:02x}").repeat(16));
        let journal = |last: u8, tail: &str| {
            format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES ({}, {tail})",
                id(last)
            )
        };
        // A link out of `replaces` and into `journal`, with the remake flag of `journal`.
        let link = |journal: &str, remake: u8, replaces: &str, point: i64| {
            format!("INSERT INTO journal_links VALUES ({journal}, {remake}, {replaces}, {point})")
        };
        let good = [
            journal(1, "'a-test', 0, zeroblob(32), 0, 1"),
            // 2 is a cut of 1 at 5, which keeps the base of 1, and 3 a remake of 2.
            journal(2, "'a-test', 0, zeroblob(32), 0, 0"),
            journal(3, "'a-test', 0, zeroblob(32), 1, 0"),
            journal(4, "'a-test', 0, zeroblob(32), 0, 0"),
            journal(6, "'a-test', 0, zeroblob(32), 1, 0"),
            "INSERT INTO command_zones VALUES ('u1', 'a-test')".to_string(),
            link(&id(2), 0, &id(1), 5),
            link(&id(3), 1, &id(2), 0),
        ];
        for statement in &good {
            connection.execute(statement, []).expect(statement);
        }
        let bad = [
            // A second link out of 1, and a second link into 2.
            link(&id(4), 0, &id(1), 5),
            link(&id(2), 0, &id(5), 5),
            // A link into a journal that has no row, and one whose flag is not its journal's.
            link(&id(7), 0, &id(5), 1),
            link(&id(4), 1, &id(5), 0),
            link(&id(6), 0, &id(5), 0),
            // A remake with a point, a link to itself, a negative point, and ids out of shape.
            link(&id(6), 1, &id(5), 1),
            link(&id(4), 0, &id(4), 1),
            link(&id(4), 0, &id(5), -1),
            link(&id(4), 0, "zeroblob(16)", 0),
            link(&id(4), 0, "x'0101'", 1),
            link("x'0404'", 0, &id(5), 1),
            link(&id(4), 2, &id(5), 0),
            // The journals: an id recorded before, with either flag.
            journal(1, "'a-test', 0, zeroblob(32), 0, 1"),
            journal(1, "'a-test', 0, zeroblob(32), 1, 1"),
            journal(9, "'', 0, zeroblob(32), 0, 1"),
            journal(9, "'a-test', -1, zeroblob(32), 0, 1"),
            journal(9, "'a-test', 0, zeroblob(31), 0, 1"),
            journal(9, "'a-test', 0, zeroblob(32), 2, 1"),
            journal(9, "'a-test', 0, zeroblob(32), 0, 2"),
            "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
             VALUES (x'0101', 'a-test', 0, zeroblob(32), 0, 1)"
                .to_string(),
            // A writer that leaves out `in_place`, `remake`, `base` or `base_checksum` fails.
            format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake)
                 VALUES ({}, 'a-test', 0, zeroblob(32), 0)",
                id(9)
            ),
            format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, in_place)
                 VALUES ({}, 'a-test', 0, zeroblob(32), 0)",
                id(9)
            ),
            format!(
                "INSERT INTO journals (journal, zone, base_checksum, remake, in_place)
                 VALUES ({}, 'a-test', zeroblob(32), 0, 0)",
                id(9)
            ),
            format!(
                "INSERT INTO journals (journal, zone, base, remake, in_place)
                 VALUES ({}, 'a-test', 0, 0, 0)",
                id(9)
            ),
            // The zones of a command.
            "INSERT INTO command_zones VALUES ('u1', '')".to_string(),
            "INSERT INTO command_zones VALUES ('u1', NULL)".to_string(),
            "INSERT INTO command_zones VALUES ('u1', 'a-test')".to_string(),
            "INSERT INTO command_zones VALUES ('nobody', 'a-test')".to_string(),
            // The row of a journal that a link goes into stays while the link does.
            format!("DELETE FROM journals WHERE journal = {}", id(3)),
        ];
        for statement in &bad {
            assert!(connection.execute(statement, []).is_err(), "{statement}");
        }
    }

    /// The zones of a command go in with its row, and go with it. A repeated identifier writes
    /// none. An empty list and an empty name write nothing at all.
    #[test]
    fn a_command_records_its_zones_with_its_row() {
        let (_dir, store) = store();
        let update = ChangeOrigin::DynamicUpdate {
            zone: "home-arpa".into(),
        };
        let zones = ["b-test", "a-test", "a-test"];
        store
            .record_without_revision(&id("u1"), &update, "update", &zones, 100)
            .unwrap();
        assert_eq!(store.zones_of(&id("u1")).unwrap(), ["a-test", "b-test"]);
        store
            .record_without_revision(&id("u1"), &update, "update", &["c-test"], 110)
            .unwrap();
        assert_eq!(store.zones_of(&id("u1")).unwrap(), ["a-test", "b-test"]);

        for zones in [&["a-test", ""][..], &[][..]] {
            assert!(matches!(
                store.record_without_revision(&id("u2"), &update, "update", zones, 120),
                Err(StoreError::Refused { .. })
            ));
            assert!(store.get(&id("u2")).unwrap().is_none(), "the row stayed");
        }

        store
            .lock()
            .execute("DELETE FROM commands WHERE id = 'u1'", [])
            .unwrap();
        assert!(store.zones_of(&id("u1")).unwrap().is_empty());
    }

    /// The zones of a command land with its row: where they cannot be written, the row is gone
    /// too.
    #[test]
    fn the_zones_of_a_command_land_with_its_row() {
        let (_dir, store) = store();
        store
            .lock()
            .execute("ALTER TABLE command_zones RENAME TO command_zones_gone", [])
            .unwrap();
        let update = ChangeOrigin::DynamicUpdate {
            zone: "a-test".into(),
        };
        assert!(matches!(
            store.record_without_revision(&id("u1"), &update, "update", &["a-test"], 100),
            Err(StoreError::Failed { .. })
        ));
        assert!(store.get(&id("u1")).unwrap().is_none(), "the row stayed");
    }

    /// A journal is recorded out of place with its zone, header and first revision, then in
    /// place. A second record of the id and a place for an id that is not there are refused.
    #[test]
    fn a_journal_is_recorded_before_it_is_in_place() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 7, [9; 32], 3)
            .unwrap();
        assert_eq!(
            store.journal([1; 16]).unwrap().unwrap(),
            JournalRow {
                zone: Some("a-test".into()),
                base: 7,
                base_checksum: [9; 32],
                remake: false,
                in_place: false,
                freeze_read: None,
            }
        );
        assert_eq!(store.first_revision([1; 16]).unwrap(), Some(3));
        store.record_in_place([1; 16]).unwrap();
        store.record_in_place([1; 16]).unwrap();
        assert!(store.journal([1; 16]).unwrap().unwrap().in_place);

        let refused = |result: Result<(), StoreError>| {
            assert!(
                matches!(result, Err(StoreError::Refused { .. })),
                "{result:?}"
            );
        };
        refused(store.record_journal([1; 16], "b-test", 0, [0; 32], 5));
        refused(store.record_in_place([2; 16]));
        refused(store.record_journal([3; 16], "", 0, [0; 32], 1));
        refused(store.record_journal([3; 16], "a-test", u64::MAX, [0; 32], 1));
        assert!(store.journal([3; 16]).unwrap().is_none());
        assert_eq!(store.first_revision([3; 16]).unwrap(), None);
        // The refusal of the second record kept the first row whole.
        assert_eq!(store.first_revision([1; 16]).unwrap(), Some(3));
        assert_eq!(
            store.journal([1; 16]).unwrap().unwrap().zone.as_deref(),
            Some("a-test")
        );
    }

    /// The row of a journal and its first revision land together: where the second write fails,
    /// the first is gone too.
    #[test]
    fn the_row_of_a_journal_and_its_first_revision_land_together() {
        let (_dir, store) = store();
        store
            .lock()
            .execute(
                "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.record_journal([1; 16], "a-test", 0, [0; 32], 1),
            Err(StoreError::Failed { .. })
        ));
        assert_eq!(store.journal([1; 16]).unwrap(), None);
    }

    /// `journal` reads each flag from its own column.
    #[test]
    fn a_journal_reads_its_remake_and_its_place_apart() {
        let (_dir, store) = store();
        store
            .lock()
            .execute(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (x'01010101010101010101010101010101', 'a-test', 0, zeroblob(32), 1, 0)",
                [],
            )
            .unwrap();
        let row = store.journal([1; 16]).unwrap().unwrap();
        assert_eq!((row.remake, row.in_place), (true, false));
    }

    /// The journals come back in the order they were recorded, and a number does not come back
    /// after a row goes.
    #[test]
    fn journals_keep_the_order_they_were_recorded_in() {
        let (_dir, store) = store();
        for last in [9u8, 2, 5] {
            store
                .record_journal([last; 16], "a-test", 0, [0; 32], 1)
                .unwrap();
        }
        let recorded = |store: &ControlStore| -> Vec<i64> {
            let connection = store.lock();
            let mut statement = connection
                .prepare("SELECT recorded FROM journals ORDER BY recorded")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(recorded(&store), [1, 2, 3]);
        store
            .lock()
            .execute("DELETE FROM journals WHERE recorded = 3", [])
            .unwrap();
        store
            .record_journal([7; 16], "a-test", 0, [0; 32], 1)
            .unwrap();
        assert_eq!(recorded(&store), [1, 2, 4], "a number came back");
    }

    /// Every row of the three tables of journals, each column quoted, in a fixed order, to compare
    /// a ledger before and after a refused write.
    fn journal_tables(store: &ControlStore) -> Vec<String> {
        let connection = store.lock();
        let mut rows = Vec::new();
        for query in [
            "SELECT quote(recorded) || '|' || quote(journal) || '|' || quote(zone) || '|' ||
                    quote(base) || '|' || quote(base_checksum) || '|' || quote(remake) || '|' ||
                    quote(in_place)
             FROM journals ORDER BY recorded",
            "SELECT quote(journal) || '|' || quote(remake) || '|' || quote(replaces) || '|' ||
                    quote(point)
             FROM journal_links ORDER BY journal",
            "SELECT quote(journal) || '|' || quote(revision) FROM journal_first_revision
             ORDER BY journal",
        ] {
            let mut statement = connection.prepare(query).unwrap();
            let found = statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(Result::unwrap);
            rows.extend(found);
        }
        rows
    }

    /// Migration 19 gives each journal of an older ledger no reading of its freeze state (ADR-309):
    /// a first journal, a cut and a remake, written at migration 18 as an older build wrote them,
    /// each read `None` after the open, and their links stay. The control: a remake recorded after
    /// the open reads what its writer stated.
    #[test]
    fn migration_19_gives_each_journal_of_an_older_ledger_no_reading() {
        let dir = tempfile::tempdir().unwrap();
        let connection =
            open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..18]).unwrap();
        connection
            .execute_batch(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'01010101010101010101010101010101', 'a-test', 0, zeroblob(32), 0, 1),
                          (x'02020202020202020202020202020202', 'a-test', 0, zeroblob(32), 0, 1),
                          (x'03030303030303030303030303030303', 'a-test', 0, zeroblob(32), 1, 1);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'02020202020202020202020202020202', 0,
                           x'01010101010101010101010101010101', 4),
                          (x'03030303030303030303030303030303', 1,
                           x'02020202020202020202020202020202', 0);",
            )
            .unwrap();
        drop(connection);
        let store = ControlStore::open(dir.path()).unwrap();
        for journal in [[1; 16], [2; 16], [3; 16]] {
            assert_eq!(store.journal(journal).unwrap().unwrap().freeze_read, None);
        }
        assert_eq!(
            store.replacement([2; 16]).unwrap(),
            Some(Replacement::Cut {
                from: [1; 16],
                at: 4
            })
        );
        assert_eq!(
            store.replacement([3; 16]).unwrap(),
            Some(Replacement::Remake {
                from: Some([2; 16])
            })
        );
        store
            .record_replacement(
                [4; 16],
                "a-test",
                0,
                [0; 32],
                1,
                Replacement::Remake {
                    from: Some([3; 16]),
                },
                FreezeRead::Held,
            )
            .unwrap();
        assert_eq!(
            store.journal([4; 16]).unwrap().unwrap().freeze_read,
            Some(FreezeRead::Held)
        );
    }

    /// Each reading of a cut and of a remake is kept as its writer states it, in the words of the
    /// column, and comes back as it went in. A first journal holds none.
    #[test]
    fn each_reading_of_a_replacement_is_kept_as_written() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 1)
            .unwrap();
        let readings = [
            (FreezeRead::Read, "read"),
            (FreezeRead::Unread, "unread"),
            (FreezeRead::Held, "held"),
        ];
        let mut last = [1u8; 16];
        for (at, (reading, text)) in readings.into_iter().enumerate() {
            for remake in [false, true] {
                let journal = [u8::try_from(10 + at * 2 + usize::from(remake)).unwrap(); 16];
                let replacement = match remake {
                    true => Replacement::Remake { from: Some(last) },
                    false => Replacement::Cut { from: last, at: 0 },
                };
                store
                    .record_replacement(journal, "a-test", 0, [0; 32], 1, replacement, reading)
                    .unwrap();
                assert_eq!(
                    store.journal(journal).unwrap().unwrap().freeze_read,
                    Some(reading)
                );
                let column: String = store
                    .lock()
                    .query_row(
                        "SELECT freeze_read FROM journals WHERE journal = ?1",
                        params![journal.as_slice()],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(column, text);
                last = journal;
            }
        }
        assert_eq!(store.journal([1; 16]).unwrap().unwrap().freeze_read, None);
    }

    /// The ledger refuses a reading that it does not know. The control: a reading that it knows
    /// is taken, and so is none, which a first journal holds.
    #[test]
    fn the_ledger_refuses_a_reading_that_it_does_not_know() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 1)
            .unwrap();
        let set = |text: Option<&str>| {
            store.lock().execute(
                "UPDATE journals SET freeze_read = ?1 WHERE journal = ?2",
                params![text, [1u8; 16].as_slice()],
            )
        };
        assert!(set(Some("maybe")).is_err());
        assert!(set(Some("Read")).is_err());
        assert_eq!(set(Some("read")).unwrap(), 1);
        assert_eq!(
            store.journal([1; 16]).unwrap().unwrap().freeze_read,
            Some(FreezeRead::Read)
        );
        assert_eq!(set(None).unwrap(), 1);
        assert_eq!(store.journal([1; 16]).unwrap().unwrap().freeze_read, None);
    }

    /// A ledger of migration 4 with one journal, `[9; 16]`, that the migration records with no
    /// zone.
    fn ledger_with_a_journal_before_migration_5() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let connection = open(&dir.path().join(FILE), Durability::Flush, &MIGRATIONS[..4]).unwrap();
        connection
            .execute(
                "INSERT INTO journal_highest (journal, sequence)
                 VALUES (x'09090909090909090909090909090909', 4)",
                [],
            )
            .unwrap();
        drop(connection);
        let store = ControlStore::open(dir.path()).unwrap();
        (dir, store)
    }

    /// A journal command records its audit row in the transaction of its journal and link
    /// (ADR-079): `activated`, so it waits for nothing, finished when it ran, naming the zone, and
    /// in the audit. A link that the ledger refuses writes no row and no journal. An identifier
    /// recorded already, and the origin of a dynamic update, are refused with nothing written.
    #[test]
    fn a_journal_command_records_its_row_with_its_journal() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 1)
            .unwrap();
        let origin = api();
        let command = |name| JournalCommand {
            id: name,
            origin: &origin,
            summary: "zone journal remake a-test",
            now: 400,
        };
        let remake = Replacement::Remake {
            from: Some([1; 16]),
        };
        let first = id("remake-1");
        store
            .record_journal_command(
                &command(&first),
                [2; 16],
                "a-test",
                0,
                [0; 32],
                1,
                remake,
                FreezeRead::Unread,
            )
            .unwrap();
        let row = store.get(&first).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Activated);
        assert_eq!(row.revision, None);
        assert_eq!((row.received_at, row.finished_at), (400, Some(400)));
        assert_eq!(row.summary, "zone journal remake a-test");
        assert_eq!(row.origin, api());
        assert_eq!(store.zones_of(&first).unwrap(), vec!["a-test".to_string()]);
        let audit = store.audit(0, 10).unwrap();
        assert!(audit.iter().any(|row| row.id == first), "{audit:?}");
        assert_eq!(store.successor([1; 16]).unwrap(), Some([2; 16]));
        assert!(store.unfinished().unwrap().is_empty());

        // A second link out of journal 1 is refused, and its row goes with it.
        let refused = id("remake-2");
        store
            .record_journal_command(
                &command(&refused),
                [3; 16],
                "a-test",
                0,
                [0; 32],
                1,
                remake,
                FreezeRead::Unread,
            )
            .expect_err("journal 1 is replaced already");
        assert!(store.get(&refused).unwrap().is_none());
        assert!(store.journal([3; 16]).unwrap().is_none());

        // The identifier of the first run is refused, with no journal written.
        let again = Replacement::Remake {
            from: Some([2; 16]),
        };
        let error = store
            .record_journal_command(
                &command(&first),
                [4; 16],
                "a-test",
                0,
                [0; 32],
                1,
                again,
                FreezeRead::Unread,
            )
            .expect_err("the identifier is recorded already");
        assert!(error.to_string().contains("recorded already"), "{error}");
        assert!(store.journal([4; 16]).unwrap().is_none());
        assert_eq!(store.successor([2; 16]).unwrap(), None);

        // A journal command is no writer that the server runs for itself: neither an update, nor a
        // move of the serial witness, nor an expiry sweep.
        let origins = [
            ChangeOrigin::DynamicUpdate {
                zone: "a-test".into(),
            },
            ChangeOrigin::Witness {
                zone: "a-test".into(),
            },
            ChangeOrigin::Expiry {
                zone: "a-test".into(),
            },
        ];
        for origin in &origins {
            let hidden = id(&format!("remake-{}", origin.label()));
            let error = store
                .record_journal_command(
                    &JournalCommand {
                        id: &hidden,
                        origin,
                        summary: "zone journal remake a-test",
                        now: 400,
                    },
                    [5; 16],
                    "a-test",
                    0,
                    [0; 32],
                    1,
                    again,
                    FreezeRead::Unread,
                )
                .expect_err("a journal command is no writer of the server");
            assert!(
                error.to_string().contains("the server writes for itself"),
                "{error}"
            );
            assert!(error.to_string().contains("no expiry sweep"), "{error}");
            assert!(store.get(&hidden).unwrap().is_none());
            assert!(store.journal([5; 16]).unwrap().is_none());
        }
    }

    /// A cut, a remake of the cut, and a remake with no journal to replace record their journals
    /// and links, and the two reads give each link from either end.
    #[test]
    fn a_cut_and_a_remake_record_their_links() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 3, [3; 32], 1)
            .unwrap();
        let cut = Replacement::Cut {
            from: [1; 16],
            at: 6,
        };
        store
            .record_replacement([2; 16], "a-test", 3, [3; 32], 2, cut, FreezeRead::Unread)
            .unwrap();
        let remake = Replacement::Remake {
            from: Some([2; 16]),
        };
        store
            .record_replacement([3; 16], "a-test", 0, [0; 32], 2, remake, FreezeRead::Unread)
            .unwrap();
        let alone = Replacement::Remake { from: None };
        store
            .record_replacement([4; 16], "b-test", 0, [0; 32], 3, alone, FreezeRead::Unread)
            .unwrap();

        assert_eq!(store.replacement([1; 16]).unwrap(), None);
        assert_eq!(store.replacement([2; 16]).unwrap(), Some(cut));
        assert_eq!(store.replacement([3; 16]).unwrap(), Some(remake));
        assert_eq!(store.replacement([4; 16]).unwrap(), Some(alone));
        assert_eq!(store.replacement([5; 16]).unwrap(), None);
        assert_eq!(store.successor([1; 16]).unwrap(), Some([2; 16]));
        assert_eq!(store.successor([2; 16]).unwrap(), Some([3; 16]));
        assert_eq!(store.successor([3; 16]).unwrap(), None);
        assert_eq!(store.successor([4; 16]).unwrap(), None);

        let row = store.journal([2; 16]).unwrap().unwrap();
        assert_eq!(
            (row.base, row.base_checksum, row.remake, row.in_place),
            (3, [3; 32], false, false)
        );
        assert!(store.journal([3; 16]).unwrap().unwrap().remake);
        assert_eq!(store.first_revision([3; 16]).unwrap(), Some(2));
        assert_eq!(store.first_revision([4; 16]).unwrap(), Some(3));
    }

    /// A prune raises the base of a journal in place, up alone: the ledger takes a higher base,
    /// and the same base with its checksum again as no change. It refuses a lower base, the same
    /// base with another checksum, a journal not in place and a journal it does not record, and
    /// each refusal writes nothing (ADR-151).
    #[test]
    fn a_pruned_base_moves_up_alone() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 3, [3; 32], 1)
            .unwrap();
        let refused = |result: Result<(), StoreError>| {
            assert!(
                matches!(result, Err(StoreError::Refused { .. })),
                "{result:?}"
            );
        };
        refused(store.record_pruned_base([1; 16], 7, [7; 32]));
        store.record_in_place([1; 16]).unwrap();
        store.record_pruned_base([1; 16], 7, [7; 32]).unwrap();
        store.record_pruned_base([1; 16], 7, [7; 32]).unwrap();
        let before = journal_tables(&store);
        refused(store.record_pruned_base([1; 16], 5, [5; 32]));
        refused(store.record_pruned_base([1; 16], 7, [8; 32]));
        refused(store.record_pruned_base([2; 16], 9, [9; 32]));
        refused(store.record_pruned_base([1; 16], u64::MAX, [9; 32]));
        assert_eq!(journal_tables(&store), before);
        let row = store.journal([1; 16]).unwrap().unwrap();
        assert_eq!((row.base, row.base_checksum), (7, [7; 32]));

        // A journal that a cut replaced stays in place, and takes no base.
        let cut = Replacement::Cut {
            from: [1; 16],
            at: 9,
        };
        store
            .record_replacement([3; 16], "a-test", 7, [7; 32], 2, cut, FreezeRead::Unread)
            .unwrap();
        let before = journal_tables(&store);
        refused(store.record_pruned_base([1; 16], 8, [8; 32]));
        assert_eq!(journal_tables(&store), before);
    }

    /// A cut of a file whose base a prune raised, where a crash came before the ledger took it,
    /// keeps the base of the file. The ledger raises the row of the journal it replaces to that
    /// base in the same transaction. A cut below the base that the ledger records, and one above
    /// the base of a journal that was never in place, are refused, with nothing written
    /// (ADR-151).
    #[test]
    fn a_cut_takes_the_base_of_a_pruned_file() {
        let (_dir, store) = store();
        store
            .record_journal([1; 16], "a-test", 3, [3; 32], 1)
            .unwrap();
        store.record_in_place([1; 16]).unwrap();
        let cut = Replacement::Cut {
            from: [1; 16],
            at: 9,
        };
        store
            .record_replacement([2; 16], "a-test", 7, [7; 32], 2, cut, FreezeRead::Unread)
            .unwrap();
        for journal in [[1; 16], [2; 16]] {
            let row = store.journal(journal).unwrap().unwrap();
            assert_eq!((row.base, row.base_checksum), (7, [7; 32]));
        }

        store
            .record_journal([4; 16], "b-test", 5, [5; 32], 1)
            .unwrap();
        let before = journal_tables(&store);
        let below = Replacement::Cut {
            from: [4; 16],
            at: 9,
        };
        let result =
            store.record_replacement([5; 16], "b-test", 4, [4; 32], 2, below, FreezeRead::Unread);
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
        // A higher base of a journal that was never in place is no file that a prune wrote.
        let unplaced = Replacement::Cut {
            from: [4; 16],
            at: 9,
        };
        let result = store.record_replacement(
            [5; 16],
            "b-test",
            6,
            [6; 32],
            2,
            unplaced,
            FreezeRead::Unread,
        );
        assert!(
            matches!(result, Err(StoreError::Refused { .. })),
            "{result:?}"
        );
        assert_eq!(journal_tables(&store), before);
    }

    /// The zones of the journals come once each, and a row from before migration 5 gives none.
    #[test]
    fn the_zones_of_the_journals_leave_out_a_row_with_no_zone() {
        let (_dir, store) = ledger_with_a_journal_before_migration_5();
        assert!(store.zones_with_journals().unwrap().is_empty());
        for (journal, zone) in [(1, "b-test"), (2, "a-test"), (3, "b-test")] {
            store
                .record_journal([journal; 16], zone, 0, [0; 32], 1)
                .unwrap();
        }
        assert_eq!(store.zones_with_journals().unwrap(), ["a-test", "b-test"]);
    }

    /// Each refusal of a link writes nothing: not the journal, not its first revision, not the
    /// link, and not the zone of a journal from before migration 5.
    #[test]
    fn a_link_that_breaks_a_rule_writes_nothing() {
        let (_dir, store) = ledger_with_a_journal_before_migration_5();
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 1)
            .unwrap();
        let remake = |from| Replacement::Remake { from: Some(from) };
        let cut = |from, at| Replacement::Cut { from, at };
        store
            .record_replacement(
                [2; 16],
                "a-test",
                0,
                [0; 32],
                1,
                remake([1; 16]),
                FreezeRead::Unread,
            )
            .unwrap();
        store
            .record_journal([5; 16], "b-test", 0, [0; 32], 1)
            .unwrap();
        let before = journal_tables(&store);

        let refused = |result: Result<(), StoreError>| {
            assert!(
                matches!(result, Err(StoreError::Refused { .. })),
                "{result:?}"
            );
        };
        let record = |journal: u8, zone: &str, base: u64, checksum: [u8; 32], how: Replacement| {
            store.record_replacement(
                [journal; 16],
                zone,
                base,
                checksum,
                1,
                how,
                FreezeRead::Unread,
            )
        };
        // A second link out of 1.
        refused(record(3, "a-test", 0, [0; 32], remake([1; 16])));
        // A link into a journal recorded before, with a link or without one.
        refused(record(2, "a-test", 0, [0; 32], remake([5; 16])));
        refused(record(5, "b-test", 0, [0; 32], remake([2; 16])));
        // A link between two zones.
        refused(record(3, "b-test", 0, [0; 32], remake([2; 16])));
        // A link of a journal to itself, and to the id of zeros.
        refused(record(3, "a-test", 0, [0; 32], remake([3; 16])));
        refused(record(3, "a-test", 0, [0; 32], remake([0; 16])));
        refused(record(3, "a-test", 0, [0; 32], cut([0; 16], 1)));
        // A remake that keeps a base or a checksum.
        refused(record(3, "a-test", 1, [0; 32], remake([2; 16])));
        refused(record(3, "a-test", 0, [1; 32], remake([2; 16])));
        refused(record(
            3,
            "a-test",
            1,
            [0; 32],
            Replacement::Remake { from: None },
        ));
        // A cut that keeps the base of the journal it replaces with another checksum, or cuts
        // below its own base. A base below the recorded one is in the test of the pruned base.
        refused(record(3, "a-test", 0, [1; 32], cut([2; 16], 4)));
        refused(record(3, "a-test", 5, [0; 32], cut([7; 16], 4)));
        // Refusals that name the journal from before migration 5 leave it with no zone.
        refused(record(3, "a-test", 0, [1; 32], cut([9; 16], 4)));
        refused(record(3, "a-test", 0, [1; 32], remake([9; 16])));
        refused(record(1, "a-test", 0, [0; 32], remake([9; 16])));
        // Values outside the ledger.
        refused(record(3, "", 0, [0; 32], remake([2; 16])));
        refused(record(
            0,
            "a-test",
            0,
            [0; 32],
            Replacement::Remake { from: None },
        ));
        refused(record(3, "a-test", 0, [0; 32], cut([2; 16], u64::MAX)));
        refused(store.record_replacement(
            [3; 16],
            "a-test",
            0,
            [0; 32],
            0,
            remake([2; 16]),
            FreezeRead::Unread,
        ));
        assert_eq!(journal_tables(&store), before);
        assert_eq!(store.journal([9; 16]).unwrap().unwrap().zone, None);
    }

    /// A row before migration 5 names no zone, and takes the zone of the journal that replaces
    /// it. A journal that the ledger never recorded gets no row, only the link names it, and it
    /// cannot be recorded later.
    #[test]
    fn a_link_gives_its_zone_to_a_row_without_one() {
        let (_dir, store) = ledger_with_a_journal_before_migration_5();
        let cut = Replacement::Cut {
            from: [9; 16],
            at: 4,
        };
        store
            .record_replacement([2; 16], "a-test", 0, [0; 32], 1, cut, FreezeRead::Unread)
            .unwrap();
        let row = store.journal([9; 16]).unwrap().unwrap();
        assert_eq!((row.zone.as_deref(), row.in_place), (Some("a-test"), true));

        let unknown = Replacement::Remake {
            from: Some([7; 16]),
        };
        store
            .record_replacement(
                [3; 16],
                "a-test",
                0,
                [0; 32],
                1,
                unknown,
                FreezeRead::Unread,
            )
            .unwrap();
        assert_eq!(store.journal([7; 16]).unwrap(), None);
        assert_eq!(store.successor([7; 16]).unwrap(), Some([3; 16]));
        // A journal that a link names as replaced comes before its replacement, so it cannot be
        // recorded after it, in this zone or another.
        for zone in ["a-test", "b-test"] {
            assert!(matches!(
                store.record_journal([7; 16], zone, 0, [0; 32], 1),
                Err(StoreError::Refused { .. })
            ));
        }
        assert_eq!(store.journal([7; 16]).unwrap(), None);
        assert!(matches!(
            store.record_journal([0; 16], "a-test", 0, [0; 32], 1),
            Err(StoreError::Refused { .. })
        ));
    }

    /// The journal, its first revision, its link and the zone it gives land together: where the
    /// last write fails, the others are gone too.
    #[test]
    fn a_replacement_lands_whole_or_not_at_all() {
        let (_dir, store) = ledger_with_a_journal_before_migration_5();
        store
            .lock()
            .execute_batch(
                "CREATE TRIGGER no_link BEFORE INSERT ON journal_links
                 BEGIN SELECT RAISE(ABORT, 'no link'); END;",
            )
            .unwrap();
        let before = journal_tables(&store);
        let cut = Replacement::Cut {
            from: [9; 16],
            at: 4,
        };
        assert!(matches!(
            store.record_replacement([2; 16], "a-test", 0, [0; 32], 1, cut, FreezeRead::Unread),
            Err(StoreError::Failed { .. })
        ));
        assert_eq!(journal_tables(&store), before);
    }

    /// Record `journal` in place where `place` says so and the ledger holds it, and say whether the
    /// ledger holds it.
    fn seed_in_place(store: &ControlStore, journal: [u8; 16], place: bool) -> bool {
        let held = store.journal(journal).unwrap().is_some();
        if held && place {
            store.record_in_place(journal).unwrap();
        }
        held
    }

    /// A random walk of records and links over many ids and two zones. After every step, a link
    /// goes from an older journal to a newer one of the same zone, at most one link leaves a
    /// journal, a remake keeps no point, and a refused step was a refusal of the ledger that
    /// changed nothing. A cut keeps at least the base of the journal it replaces. A prune raises
    /// the base of any journal in place that nothing replaces, a remake too (ADR-151), so the walk
    /// holds no rule of the base of a remake.
    #[test]
    fn links_keep_their_rules_over_any_order_of_writes() {
        let (_dir, store) = store();
        let mut seed: u64 = 0x5eed_1234_abcd_0001;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        // An id from 1 to 1,000. Half the links name a journal recorded before, so a second link
        // out of a journal comes up.
        let id = |number: u64| {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&(number + 1).to_be_bytes());
            id
        };
        let mut recorded: Vec<[u8; 16]> = Vec::new();
        for _ in 0..2_000 {
            let journal = id(next(1_000));
            let from = match recorded.len() {
                0 => id(next(1_000)),
                count if next(2) == 0 => recorded[usize::try_from(next(count as u64)).unwrap()],
                _ => id(next(1_000)),
            };
            let zone = ["a-test", "b-test"][usize::try_from(next(2)).unwrap()];
            let (base, checksum) = if next(4) == 0 {
                (1, [1; 32])
            } else {
                (0, [0; 32])
            };
            let step = next(5);
            // A prune of a journal recorded before, placed or not, replaced or not. The place is
            // set before the ledger is read, so the checks below see the prune alone.
            let pruned = step == 4 && seed_in_place(&store, from, next(2) == 0);
            let before = journal_tables(&store);
            let result = match step {
                4 if pruned => {
                    let raised = 1 + next(3);
                    let checksum = [u8::try_from(raised).unwrap(); 32];
                    store.record_pruned_base(from, raised, checksum)
                }
                4 => Err(StoreError::refused(&"no journal to prune")),
                0 => store.record_journal(journal, zone, base, checksum, 1),
                1 => {
                    let cut = Replacement::Cut { from, at: next(3) };
                    store.record_replacement(
                        journal,
                        zone,
                        base,
                        checksum,
                        1,
                        cut,
                        FreezeRead::Unread,
                    )
                }
                2 => {
                    let remake = Replacement::Remake { from: Some(from) };
                    store.record_replacement(
                        journal,
                        zone,
                        base,
                        checksum,
                        1,
                        remake,
                        FreezeRead::Unread,
                    )
                }
                _ => {
                    let remake = Replacement::Remake { from: None };
                    store.record_replacement(
                        journal,
                        zone,
                        base,
                        checksum,
                        1,
                        remake,
                        FreezeRead::Unread,
                    )
                }
            };
            match result {
                Ok(()) if step == 4 => {}
                Ok(()) => recorded.push(journal),
                Err(StoreError::Refused { .. }) => {
                    assert_eq!(
                        journal_tables(&store),
                        before,
                        "a refusal changed the ledger"
                    );
                }
                Err(error) => panic!("a rule fell to the schema, not the ledger: {error}"),
            }
            let connection = store.lock();
            let broken: i64 = connection
                .query_row(
                    "SELECT
                       (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          JOIN journals b ON b.journal = l.replaces
                          WHERE a.zone IS NOT b.zone OR a.recorded <= b.recorded)
                     + (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          WHERE a.remake <> l.remake OR (l.remake = 1 AND l.point <> 0))
                     + (SELECT COUNT(*) FROM (SELECT replaces FROM journal_links
                          GROUP BY replaces HAVING COUNT(*) > 1))
                     + (SELECT COUNT(*) FROM journal_links WHERE journal = replaces)
                     + (SELECT COUNT(*) FROM journal_links l
                          JOIN journals a ON a.journal = l.journal
                          JOIN journals b ON b.journal = l.replaces
                          WHERE l.remake = 0 AND (a.base < b.base OR (a.base = b.base
                            AND a.base_checksum <> b.base_checksum)))",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(broken, 0, "a rule of the links broke");
        }
        let links: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM journal_links", [], |row| row.get(0))
            .unwrap();
        assert!(
            links > 200,
            "the walk recorded too few links to prove anything: {links}"
        );
    }

    /// `journals_of` gives the journals of the zone in the order of recording, the rows from
    /// before migration 5, the journals that the header names, and the journals of another zone
    /// that a link joins to them, each with its first revision and its link. A journal of another
    /// zone with no link to the zone stays out.
    #[test]
    fn the_journals_of_a_zone_come_with_what_links_to_them() {
        let (_dir, store) = ledger_with_a_journal_before_migration_5();
        store
            .record_journal([1; 16], "a-test", 0, [0; 32], 2)
            .unwrap();
        let cut = Replacement::Cut {
            from: [1; 16],
            at: 4,
        };
        store
            .record_replacement([2; 16], "a-test", 0, [0; 32], 3, cut, FreezeRead::Unread)
            .unwrap();
        store
            .record_journal([5; 16], "b-test", 0, [0; 32], 1)
            .unwrap();
        // A journal of another zone that names one of the zone: the ledger refuses the link
        // between two zones, so the row is written by hand, as a hand edit or an old build would.
        store
            .lock()
            .execute_batch(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'06060606060606060606060606060606', 'b-test', 0, zeroblob(32), 0, 0);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'06060606060606060606060606060606', 0,
                           x'02020202020202020202020202020202', 7);",
            )
            .unwrap();
        // A journal of the zone that names one of another zone, written by hand for the same
        // reason.
        store
            .lock()
            .execute_batch(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'08080808080808080808080808080808', 'a-test', 0, zeroblob(32), 1, 0);
                 INSERT INTO journal_links (journal, remake, replaces, point)
                   VALUES (x'08080808080808080808080808080808', 1,
                           x'05050505050505050505050505050505', 0);",
            )
            .unwrap();
        let found = store.journals_of("a-test", &[]).unwrap();
        let ids: Vec<u8> = found.iter().map(|journal| journal.journal[0]).collect();
        assert_eq!(ids, [9, 1, 2, 5, 6, 8]);
        assert_eq!(found[0].row.zone, None);
        assert_eq!(found[0].first_revision, None);
        assert_eq!(
            (found[1].first_revision, found[1].replaces),
            (Some(2), None)
        );
        assert_eq!(
            (found[2].first_revision, found[2].replaces),
            (Some(3), Some(([1; 16], 4)))
        );
        assert_eq!(found[4].replaces, Some(([2; 16], 7)));
        assert_eq!(found[4].row.zone.as_deref(), Some("b-test"));
        let unrelated = store.journals_of("c-test", &[]).unwrap();
        assert!(unrelated.iter().all(|journal| journal.row.zone.is_none()));
        // A journal of another zone that the header of the file names comes along.
        let named = store.journals_of("c-test", &[[5; 16]]).unwrap();
        let ids: Vec<u8> = named.iter().map(|journal| journal.journal[0]).collect();
        assert_eq!(ids, [9, 5, 8]);
    }

    /// Opening twice is opening the same database, not two.
    #[test]
    fn migrations_run_once_however_often_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..3 {
            ControlStore::open(dir.path()).unwrap();
        }
        let store = ControlStore::open(dir.path()).unwrap();
        let versions: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM schema_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            versions,
            i64::try_from(MIGRATIONS.len()).unwrap(),
            "a migration ran again"
        );
    }

    /// A ledger of the first version, with a command in it, takes the tables of the journal places
    /// and keeps its command.
    #[test]
    fn a_first_ledger_takes_the_journal_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let first = open(&path, Durability::Flush, &MIGRATIONS[..1]).unwrap();
        first
            .execute(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES ('old', 1, 'filesystem', 'from before', 'received', 1)",
                [],
            )
            .unwrap();
        drop(first);
        let store = ControlStore::open(dir.path()).unwrap();
        assert_eq!(
            store.get(&id("old")).unwrap().unwrap().summary,
            "from before"
        );
        assert!(store.places_of(&id("old")).unwrap().is_empty());
        store
            .finish_in_journals(&id("old"), CommandState::Activated, None, 2, &[place(4, 2)])
            .unwrap();
        assert_eq!(store.highest_sequence([4; 16]).unwrap(), Some(2));
    }

    /// Migration 16 moves a ledger of 15 forward. Its rows keep what they hold and have no
    /// changes, and a new row takes them.
    #[test]
    fn migration_16_keeps_the_rows_and_gives_them_no_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = open(&path, Durability::Flush, &MIGRATIONS[..15]).unwrap();
        connection
            .execute(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES ('old', 1, 'filesystem', 'from before', 'activated', 1)",
                [],
            )
            .unwrap();
        drop(connection);

        let store = ControlStore::open(dir.path()).unwrap();
        let old = store.by_revision(1).unwrap().expect("the row stays");
        assert_eq!((old.summary.as_str(), old.changes), ("from before", None));
        let page = store.revisions(None, 10).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].changes, None);
        // A finished row from before is not written into afterwards.
        assert!(store.set_changes(&id("old"), "files = []\n").is_err());

        assert_eq!(
            revision(store.record(&id("new"), &api(), "new", 2).unwrap()),
            2
        );
        store.set_changes(&id("new"), "files = []\n").unwrap();
        let new = store.get(&id("new")).unwrap().unwrap();
        assert_eq!(new.changes.as_deref(), Some("files = []\n"));
    }

    /// What a command changed is written once, from `received`, and every read of the row gives
    /// it, a refusal after it included. A second write, a staged row, a command the ledger does
    /// not hold, the id of a record change and a text past the bound are refused, and the first
    /// text stays.
    #[test]
    fn changes_are_written_once_and_only_from_received() {
        let (_dir, store) = store();
        assert!(store.set_changes(&id("none"), "files = []\n").is_err());
        assert_eq!(
            revision(store.record(&id("c1"), &api(), "one", 100).unwrap()),
            1
        );
        let long = "x".repeat(MAX_CHANGES_BYTES + 1);
        assert!(store.set_changes(&id("c1"), &long).is_err());
        assert_eq!(store.get(&id("c1")).unwrap().unwrap().changes, None);

        store.set_changes(&id("c1"), "first").unwrap();
        assert!(store.set_changes(&id("c1"), "second").is_err());
        store
            .set_state(&id("c1"), CommandState::Failed, Some("refused"), 101)
            .unwrap();
        let row = store.by_revision(1).unwrap().unwrap();
        assert_eq!(row.changes.as_deref(), Some("first"), "a refusal keeps it");
        assert_eq!(store.revisions(None, 1).unwrap()[0].changes, row.changes);
        assert_eq!(store.get(&id("c1")).unwrap().unwrap().changes, row.changes);
        // The reads that do not use it do not carry it.
        assert_eq!(store.last_failure().unwrap().unwrap().changes, None);
        assert_eq!(store.audit(0, 10).unwrap()[0].changes, None);

        assert_eq!(
            revision(store.record(&id("c2"), &api(), "two", 102).unwrap()),
            2
        );
        store.stage(&id("c2"), b"a generation").unwrap();
        assert!(store.set_changes(&id("c2"), "late").is_err(), "staged");
        assert_eq!(store.unfinished().unwrap()[0].changes, None);
    }
}
