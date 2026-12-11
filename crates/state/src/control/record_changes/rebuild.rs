//! Migration 23: the table `record_changes` built again, for the lists `replace`, `notes` and
//! `file`, the kind of a row and the counts of an import.
//!
//! SQLite changes no `CHECK` in place, so the migration makes `record_changes_new`, copies each
//! row into it, drops the old table and renames the new one, in the one transaction of the step.
//! After the step commits, [`give_back`] gives the space of the old table back to the file system.

use std::num::NonZeroU32;
use std::path::Path;

use rusqlite::Connection;
use rusqlite::hooks::{AuthContext, Authorization};
use sqlite_base::part::Part;
use sqlite_base::write::{Checkpoint, WriteQueue};

use crate::error::StoreError;

/// Migration 23.
///
/// The new table holds every column of today, in the order of today, the two of migration 11
/// included, which keep the text that their `ADD COLUMN` gave them. Then these:
/// - `list` also takes `replace` and `notes`, two more lists of a request, and `file`, the line of
///   a zone file of an import. `line` stays 0 to 999 for a list of a request, and is 1 to
///   4294967295 for `file`. Only a row of an import names `file`.
/// - `kind` is `change` or `import`. The default is `change`, so an insert that names no kind is a
///   change, as every insert of today is.
/// - `added`, `removed`, `in_effect` and `skipped`, each in the range of a `u32`, which a row of an
///   import holds in place of `outcomes`: all four where a change row holds outcomes (`pending`,
///   `applied` and `unchanged`), and none otherwise. An `unchanged` import added and removed
///   nothing. The bound of 10,000 records is the zone's, at its admission.
///
/// The copy keeps each row and its rowid, which names a row whose key does not read, with every
/// value as it is: `kind` is `change`, and the counts are empty. It runs with
/// `ignore_check_constraints` on, so a row that a hand edit or damage made against a `CHECK` comes
/// across as it is, and the start reads around it as it did before. The pragma goes off at once.
/// A failure between the two ends the open, so no write follows on that connection. `NOT NULL`,
/// the types of `STRICT` and the keys hold in the copy as always. The runner checks the foreign
/// keys of the whole ledger after the statements and before the commit, not during the copy.
///
/// Before the copy, the step refuses a row with a value of another class than its column: a NULL
/// in a column that is `NOT NULL`, or a value that is not of the declared type. `STRICT` would
/// change a `REAL` 1.0 into the `INTEGER` 1 there, so a row that a start could not read would
/// read, and a flag of `REAL` 0.0, which counts against the shared quotas, would turn into a 0,
/// which does not. The refusal names the rowid and the columns of up to 20 such
/// rows, as migration 12 names its commands, and the ledger stays at 22 until an operator mends
/// them. Only damage, or a schema changed by hand, can put such a value in a `STRICT` table.
///
/// The rename refuses while a trigger names a table that is gone, so every trigger that names
/// `record_changes` goes before the drop, those on `commands`, `command_zones` and
/// `journal_places` included, with `IF EXISTS`, so one that a hand edit took away comes back. The
/// drop takes the four indexes of migration 11 on the table. Then the four indexes and the
/// triggers are made again, text for text, in the order of migrations 10 and 11: the ten of
/// migration 10, and the two of migration 11 on the table. The three of migration 11 on
/// `record_change_era` name no row of this table, so they stay, as `commands_records_audit` on
/// `commands` stays. The queries that read an index `INDEXED BY` find each by its old name.
///
/// One trigger changes: `record_change_settles_once` holds `kind`, which never changes, and keeps
/// the four counts as the pending row wrote them through `pending` and `applied`, as it keeps
/// `outcomes` and `serial`. A settlement to `failed` or `unknown` clears them, by the `CHECK`s.
///
/// The remade triggers keep their order among themselves, but they now come after the triggers of
/// migrations 12 and 14 on `commands`. So an update of a command that breaks a rule of both can
/// raise the message of the other one now. Each still refuses it.
///
/// `CREATE TABLE record_changes_new` has no `IF NOT EXISTS`: a table of that name that a hand edit
/// made stops the migration, which takes none of its rows.
pub(in crate::control) const MIGRATION_23: &str = "
    CREATE TEMP TABLE record_rebuild_check (found TEXT);
    CREATE TEMP TRIGGER record_rebuild_check_refuses
      BEFORE INSERT ON record_rebuild_check
    BEGIN
      SELECT RAISE(ABORT, 'migration 23 copies each row of record_changes as it is, and these rows '
                          || 'hold a value of another class than their column: ' || NEW.found
                          || '. Mend or delete them in the part control of state.sqlite, then '
                          || 'start again');
    END;
    INSERT INTO record_rebuild_check
      SELECT group_concat(found, '; ') FROM (
        SELECT 'row ' || rowid || ' (' || ltrim(classes, ', ') || ')' AS found FROM (
          SELECT rowid,
               CASE WHEN typeof(key_id) NOT IN ('blob') THEN 'key_id' ELSE '' END
               || CASE WHEN typeof(command) NOT IN ('text') THEN ', command' ELSE '' END
               || CASE WHEN typeof(caller) NOT IN ('text') THEN ', caller' ELSE '' END
               || CASE WHEN typeof(fingerprint) NOT IN ('blob') THEN ', fingerprint' ELSE '' END
               || CASE WHEN typeof(precondition) NOT IN ('text', 'null') THEN ', precondition' ELSE '' END
               || CASE WHEN typeof(revision) NOT IN ('integer') THEN ', revision' ELSE '' END
               || CASE WHEN typeof(result) NOT IN ('text') THEN ', result' ELSE '' END
               || CASE WHEN typeof(settled_at) NOT IN ('integer', 'null') THEN ', settled_at' ELSE '' END
               || CASE WHEN typeof(journal) NOT IN ('blob', 'null') THEN ', journal' ELSE '' END
               || CASE WHEN typeof(sequence) NOT IN ('integer', 'null') THEN ', sequence' ELSE '' END
               || CASE WHEN typeof(outcomes) NOT IN ('blob', 'null') THEN ', outcomes' ELSE '' END
               || CASE WHEN typeof(serial) NOT IN ('integer', 'null') THEN ', serial' ELSE '' END
               || CASE WHEN typeof(version) NOT IN ('blob', 'null') THEN ', version' ELSE '' END
               || CASE WHEN typeof(rule) NOT IN ('text', 'null') THEN ', rule' ELSE '' END
               || CASE WHEN typeof(list) NOT IN ('text', 'null') THEN ', list' ELSE '' END
               || CASE WHEN typeof(line) NOT IN ('integer', 'null') THEN ', line' ELSE '' END
               || CASE WHEN typeof(excerpt) NOT IN ('text', 'null') THEN ', excerpt' ELSE '' END
               || CASE WHEN typeof(status) NOT IN ('integer', 'null') THEN ', status' ELSE '' END
               || CASE WHEN typeof(body) NOT IN ('blob', 'null') THEN ', body' ELSE '' END
               || CASE WHEN typeof(counts_shared_quotas) NOT IN ('integer') THEN ', counts_shared_quotas' ELSE '' END
               || CASE WHEN typeof(era) NOT IN ('integer') THEN ', era' ELSE '' END
                 AS classes
            FROM record_changes)
         WHERE classes <> ''
         ORDER BY rowid LIMIT 20)
      HAVING count(*) > 0;
    DROP TRIGGER temp.record_rebuild_check_refuses;
    DROP TABLE temp.record_rebuild_check;
    CREATE TABLE record_changes_new (
        key_id        BLOB    NOT NULL PRIMARY KEY CHECK (length(key_id) = 16),
        command       TEXT    NOT NULL UNIQUE
                              CHECK (length(CAST(command AS BLOB)) = 73
                                     AND instr(command, char(0)) = 0
                                     AND substr(command, 1, 8) = 'records:'
                                     AND substr(command, 9, 32) = lower(hex(key_id))
                                     AND substr(command, 41, 1) = ':'
                                     AND substr(command, 42) NOT GLOB '*[^0-9a-f]*'),
        caller        TEXT    NOT NULL
                              CHECK (length(CAST(caller AS BLOB)) BETWEEN 1 AND 255
                                     AND instr(caller, char(0)) = 0),
        fingerprint   BLOB    NOT NULL CHECK (length(fingerprint) = 32),
        precondition  TEXT    CHECK (length(CAST(precondition AS BLOB)) BETWEEN 1 AND 1024
                                     AND instr(precondition, char(0)) = 0
                                     AND precondition NOT GLOB '*[^ -~' || char(9) || ']*'
                                     AND substr(precondition, 1, 1) GLOB '[!-~]'
                                     AND substr(precondition, -1, 1) GLOB '[!-~]'),
        revision      INTEGER NOT NULL CHECK (revision >= 1),
        result        TEXT    NOT NULL
                              CHECK (result IN ('pending', 'applied', 'unchanged', 'not_held',
                                                'refused', 'failed', 'unknown')),
        settled_at    INTEGER,
        journal       BLOB    CHECK (length(journal) = 16),
        sequence      INTEGER CHECK (sequence >= 0),
        outcomes      BLOB    CHECK (length(outcomes) BETWEEN 1 AND 1000),
        serial        INTEGER CHECK (serial BETWEEN 0 AND 4294967295),
        version       BLOB    CHECK (length(version) = 16),
        rule          TEXT    CHECK (length(CAST(rule AS BLOB)) BETWEEN 1 AND 64
                                     AND instr(rule, char(0)) = 0
                                     AND rule NOT GLOB '*[^a-z0-9-]*'),
        list          TEXT    CHECK (list IN ('add', 'remove', 'turn_off', 'turn_on', 'set_ttl',
                                              'replace', 'notes', 'file')),
        line          INTEGER,
        excerpt       TEXT    CHECK (length(CAST(excerpt AS BLOB)) <= 200
                                     AND instr(excerpt, char(0)) = 0),
        status        INTEGER CHECK (status BETWEEN 200 AND 599 AND status NOT IN (429, 503)),
        body          BLOB    CHECK (length(body) <= 16384),
        counts_shared_quotas INTEGER NOT NULL DEFAULT 1 CHECK (counts_shared_quotas IN (0, 1)),
        era INTEGER NOT NULL DEFAULT 1 CHECK (era >= 1),
        kind          TEXT    NOT NULL DEFAULT 'change' CHECK (kind IN ('change', 'import')),
        added         INTEGER CHECK (added BETWEEN 0 AND 4294967295),
        removed       INTEGER CHECK (removed BETWEEN 0 AND 4294967295),
        in_effect     INTEGER CHECK (in_effect BETWEEN 0 AND 4294967295),
        skipped       INTEGER CHECK (skipped BETWEEN 0 AND 4294967295),
        CHECK ((result IN ('pending', 'applied', 'failed', 'unknown')) = (journal IS NOT NULL)),
        CHECK ((journal IS NULL) = (sequence IS NULL)),
        CHECK ((kind = 'change' AND result IN ('pending', 'applied', 'unchanged'))
               = (outcomes IS NOT NULL)),
        CHECK ((result IN ('pending', 'applied', 'unchanged')) = (serial IS NOT NULL)),
        CHECK (result IN ('applied', 'unchanged') OR version IS NULL),
        CHECK (result <> 'unchanged' OR version IS NOT NULL),
        CHECK ((result = 'refused') = (rule IS NOT NULL)),
        CHECK ((list IS NULL) = (line IS NULL) AND (list IS NULL) = (excerpt IS NULL)),
        CHECK (rule IS NOT NULL OR list IS NULL),
        CHECK ((result = 'pending') = (status IS NULL)),
        CHECK ((status IS NULL) = (body IS NULL) AND (status IS NULL) = (settled_at IS NULL)),
        CHECK (result NOT IN ('applied', 'unchanged') OR status = 200),
        CHECK (result <> 'not_held' OR status = 404),
        CHECK (result <> 'unknown' OR status = 500),
        CHECK (result NOT IN ('refused', 'failed') OR status >= 400),
        CHECK (CASE WHEN list = 'file' THEN line BETWEEN 1 AND 4294967295
                    ELSE line BETWEEN 0 AND 999 END),
        CHECK (list IS NULL OR (list = 'file') = (kind = 'import')),
        CHECK ((kind = 'import' AND result IN ('pending', 'applied', 'unchanged'))
               = (added IS NOT NULL)),
        CHECK ((added IS NULL) = (removed IS NULL) AND (added IS NULL) = (in_effect IS NULL)
               AND (added IS NULL) = (skipped IS NULL)),
        CHECK (result <> 'unchanged' OR kind <> 'import' OR (added = 0 AND removed = 0)),
        FOREIGN KEY (command) REFERENCES commands (id)
    ) STRICT;
    PRAGMA ignore_check_constraints = ON;
    INSERT INTO record_changes_new
        (rowid, key_id, command, caller, fingerprint, precondition, revision, result, settled_at,
         journal, sequence, outcomes, serial, version, rule, list, line, excerpt, status, body,
         counts_shared_quotas, era, kind)
      SELECT rowid, key_id, command, caller, fingerprint, precondition, revision, result, settled_at,
             journal, sequence, outcomes, serial, version, rule, list, line, excerpt, status, body,
             counts_shared_quotas, era, 'change'
        FROM record_changes;
    PRAGMA ignore_check_constraints = OFF;
    DROP TRIGGER IF EXISTS record_change_starts_unsettled;
    DROP TRIGGER IF EXISTS record_change_settles_once;
    DROP TRIGGER IF EXISTS record_change_pending_stays;
    DROP TRIGGER IF EXISTS record_change_state_follows_result;
    DROP TRIGGER IF EXISTS record_change_zone_stays_on_insert;
    DROP TRIGGER IF EXISTS record_change_zone_stays_on_update;
    DROP TRIGGER IF EXISTS record_change_zone_stays_on_delete;
    DROP TRIGGER IF EXISTS record_change_place_on_insert;
    DROP TRIGGER IF EXISTS record_change_place_on_update;
    DROP TRIGGER IF EXISTS record_change_place_on_delete;
    DROP TRIGGER IF EXISTS record_change_keeps_its_era;
    DROP TRIGGER IF EXISTS record_change_starts_in_its_era;
    DROP TABLE record_changes;
    ALTER TABLE record_changes_new RENAME TO record_changes;
    CREATE INDEX record_changes_caller ON record_changes (caller, era, settled_at)
      WHERE settled_at IS NOT NULL;
    CREATE INDEX record_changes_shared
      ON record_changes (era, settled_at, counts_shared_quotas, result)
      WHERE NOT (typeof(counts_shared_quotas) = 'integer' AND counts_shared_quotas = 0)
        AND result IN ('applied', 'failed', 'unknown');
    CREATE INDEX record_changes_window ON record_changes (era, settled_at, key_id)
      WHERE settled_at IS NOT NULL;
    CREATE INDEX record_changes_pending ON record_changes (command) WHERE result = 'pending';
    CREATE TRIGGER record_change_starts_unsettled
      BEFORE INSERT ON record_changes
      WHEN NEW.result IN ('applied', 'failed', 'unknown')
        OR EXISTS (SELECT 1 FROM record_changes
                    WHERE key_id = NEW.key_id OR command = NEW.command)
        OR NOT EXISTS (
          SELECT 1 FROM commands
           WHERE id = NEW.command AND origin = 'api'
             AND revision IS NULL AND generation IS NULL
             AND state = CASE NEW.result WHEN 'pending' THEN 'received'
                                         WHEN 'unchanged' THEN 'activated'
                                         ELSE 'failed' END
             AND (state = 'failed') = (problem IS NOT NULL))
        OR (SELECT count(*) FROM command_zones WHERE command = NEW.command) <> 1
        OR EXISTS (SELECT 1 FROM journal_places WHERE command = NEW.command)
    BEGIN
      SELECT RAISE(ABORT, 'a record change starts pending or settled with no journal');
    END;
    CREATE TRIGGER record_change_settles_once
      BEFORE UPDATE ON record_changes
      WHEN OLD.result <> 'pending'
        OR NEW.result NOT IN ('pending', 'applied', 'failed', 'unknown')
        OR NEW.key_id IS NOT OLD.key_id
        OR NEW.command IS NOT OLD.command
        OR NEW.caller IS NOT OLD.caller
        OR NEW.fingerprint IS NOT OLD.fingerprint
        OR NEW.precondition IS NOT OLD.precondition
        OR NEW.revision IS NOT OLD.revision
        OR NEW.journal IS NOT OLD.journal
        OR NEW.sequence IS NOT OLD.sequence
        OR NEW.kind IS NOT OLD.kind
        OR (NEW.result IN ('pending', 'applied')
            AND (NEW.outcomes IS NOT OLD.outcomes OR NEW.serial IS NOT OLD.serial
                 OR NEW.added IS NOT OLD.added OR NEW.removed IS NOT OLD.removed
                 OR NEW.in_effect IS NOT OLD.in_effect OR NEW.skipped IS NOT OLD.skipped))
        OR (NEW.result = 'applied'
            AND NOT EXISTS (SELECT 1 FROM journal_places
                             WHERE command = NEW.command AND journal = NEW.journal
                               AND sequence = NEW.sequence))
        OR (NEW.result = 'applied'
            AND NOT EXISTS (SELECT 1 FROM journal_highest
                             WHERE journal = NEW.journal AND sequence >= NEW.sequence))
        OR (NEW.result IN ('failed', 'unknown')
            AND EXISTS (SELECT 1 FROM journal_places WHERE command = NEW.command))
    BEGIN
      SELECT RAISE(ABORT, 'a record change settles once, at its own place');
    END;
    CREATE TRIGGER record_change_pending_stays
      BEFORE DELETE ON record_changes
      WHEN OLD.result = 'pending'
    BEGIN
      SELECT RAISE(ABORT, 'a pending record change stays until it settles');
    END;
    CREATE TRIGGER record_change_state_follows_result
      BEFORE UPDATE ON commands
      WHEN EXISTS (SELECT 1 FROM record_changes WHERE command = OLD.id)
       AND (NEW.id IS NOT OLD.id
            OR NEW.origin IS NOT OLD.origin
            OR NEW.revision IS NOT NULL
            OR NEW.generation IS NOT NULL
            OR NOT EXISTS (
              SELECT 1 FROM record_changes
               WHERE command = NEW.id
                 AND NEW.state = CASE result WHEN 'pending' THEN 'received'
                                             WHEN 'applied' THEN 'activated'
                                             WHEN 'unchanged' THEN 'activated'
                                             ELSE 'failed' END
                 AND (NEW.state = 'failed') = (NEW.problem IS NOT NULL)
                 AND (result <> 'unknown'
                      OR substr(NEW.problem, 1, 24) = 'the outcome is not known')))
    BEGIN
      SELECT RAISE(ABORT, 'the state of a record change follows its result');
    END;
    CREATE TRIGGER record_change_zone_stays_on_insert
      BEFORE INSERT ON command_zones
      WHEN EXISTS (SELECT 1 FROM record_changes WHERE command = NEW.command)
    BEGIN
      SELECT RAISE(ABORT, 'the zone of a record change stays');
    END;
    CREATE TRIGGER record_change_zone_stays_on_update
      BEFORE UPDATE ON command_zones
      WHEN EXISTS (SELECT 1 FROM record_changes
                    WHERE command = OLD.command OR command = NEW.command)
    BEGIN
      SELECT RAISE(ABORT, 'the zone of a record change stays');
    END;
    CREATE TRIGGER record_change_zone_stays_on_delete
      BEFORE DELETE ON command_zones
      WHEN EXISTS (SELECT 1 FROM record_changes WHERE command = OLD.command)
    BEGIN
      SELECT RAISE(ABORT, 'the zone of a record change stays');
    END;
    CREATE TRIGGER record_change_place_on_insert
      BEFORE INSERT ON journal_places
      WHEN (EXISTS (SELECT 1 FROM record_changes WHERE command = NEW.command)
            AND NOT EXISTS (SELECT 1 FROM record_changes
                             WHERE command = NEW.command AND result = 'pending'
                               AND journal = NEW.journal AND sequence = NEW.sequence))
        OR EXISTS (SELECT 1 FROM journal_places p JOIN record_changes r ON r.command = p.command
                    WHERE p.journal = NEW.journal AND p.sequence = NEW.sequence)
    BEGIN
      SELECT RAISE(ABORT, 'the place of a record change is its own');
    END;
    CREATE TRIGGER record_change_place_on_update
      BEFORE UPDATE ON journal_places
      WHEN EXISTS (SELECT 1 FROM record_changes
                    WHERE command = OLD.command OR command = NEW.command)
    BEGIN
      SELECT RAISE(ABORT, 'the place of a record change is its own');
    END;
    CREATE TRIGGER record_change_place_on_delete
      BEFORE DELETE ON journal_places
      WHEN EXISTS (SELECT 1 FROM record_changes WHERE command = OLD.command)
    BEGIN
      SELECT RAISE(ABORT, 'the place of a record change is its own');
    END;
    CREATE TRIGGER record_change_keeps_its_era
      BEFORE UPDATE ON record_changes
      WHEN NEW.era IS NOT OLD.era OR NEW.counts_shared_quotas IS NOT OLD.counts_shared_quotas
    BEGIN
      SELECT RAISE(ABORT, 'a record change keeps its era and what it counts against');
    END;
    CREATE TRIGGER record_change_starts_in_its_era
      BEFORE INSERT ON record_changes
      WHEN NEW.era IS NOT (SELECT era FROM record_change_era WHERE id = 1)
    BEGIN
      SELECT RAISE(ABORT, 'a record change starts in the current era');
    END;
";

/// The pages that one chunk of [`give_back`] frees: 16 MiB at the page of 4 KiB, so the
/// write-ahead log holds one chunk at a time, as the give-back of the query log does
/// (`room.rs` of `query-log`).
const GIVE_BACK_PAGES: NonZeroU32 = NonZeroU32::new(4096).unwrap();

/// After migration 23 commits, outside its transaction: give the pages of the old table back to
/// the file system, in chunks, and cut the write-ahead log to nothing. The
/// rebuild leaves the pages of the old table on the free list, as many as the table, and a log of
/// its size, so the file and the log stay about twice the table where nothing gives them back.
///
/// Each chunk is a long write of the write queue of the process, which takes the long slot, so
/// every short write of the server passes in the gap after it. Each checkpoint, after a chunk and
/// at the end, runs in the queue too, with no busy handler, so it waits for no reader. The
/// connection holds no busy timeout, which the checkpoint of the queue refuses.
///
/// Best effort. A failure, or a reader that holds the log, logs one warning, with no value of the
/// ledger, and the start goes on: the space stays until later writes take the pages again or
/// `tadoru rewrite` runs. A ledger made before the open set `auto_vacuum = INCREMENTAL` cannot
/// give its free pages back by the pragma, so only its log is cut.
///
/// The give-back reads `auto_vacuum` and `freelist_count`, which the guard of the part denies. Its
/// statements are code of the build, with no input, so it runs with the guard off, and the guard
/// goes back on before this returns.
///
/// # Errors
///
/// The error of SQLite where the guard does not come off or does not go back on: the open of the
/// ledger refuses then, so no connection without its guard serves.
pub(in crate::control) fn give_back(
    connection: &mut Connection,
    path: &Path,
) -> Result<(), StoreError> {
    let guard = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    connection
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .map_err(guard)?;
    if let Err(error) = give_back_pages(connection) {
        tracing::warn!(
            database = %path.display(),
            %error,
            "the space that the rebuild of record_changes freed stays in the file until tadoru rewrite"
        );
    }
    Part::Control.guard(connection).map_err(guard)
}

/// [`give_back`], with its first error.
fn give_back_pages(connection: &mut Connection) -> Result<(), StoreError> {
    let number = |connection: &Connection, pragma: &str| -> Result<u64, StoreError> {
        connection
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .map_err(|error| StoreError::failed("giving back free pages", &error))
    };
    if number(connection, "auto_vacuum")? == 2 {
        // Each chunk frees its pages, or the loop ends: a bound of the chunks of the free list
        // that the step left, and one more.
        let chunks =
            number(connection, "freelist_count")?.div_ceil(u64::from(GIVE_BACK_PAGES.get())) + 1;
        for _ in 0..chunks {
            let free = number(connection, "freelist_count")?;
            if free == 0 {
                break;
            }
            #[cfg(test)]
            super::super::queue_tests::asking(super::super::queue_tests::GiveBack::Chunk);
            WriteQueue::of_the_process()
                .ask_long()
                .give_back(connection, GIVE_BACK_PAGES)?;
            #[cfg(test)]
            super::super::queue_tests::gave(super::super::queue_tests::GiveBack::Chunk);
            // The log of a chunk folds in before the next, so it holds one chunk at a time. A
            // reader that holds it leaves it for the next checkpoint.
            checkpoint(connection)?;
            if number(connection, "freelist_count")? >= free {
                break;
            }
        }
    }
    match checkpoint(connection)? {
        Checkpoint::Cut => Ok(()),
        Checkpoint::Busy => Err(StoreError::Failed {
            operation: "cutting the write-ahead log",
            problem: String::from("a reader holds the write-ahead log"),
        }),
    }
}

/// A checkpoint that cuts the log of `connection`, in the write queue of the process.
fn checkpoint(connection: &Connection) -> Result<Checkpoint, StoreError> {
    #[cfg(test)]
    super::super::queue_tests::asking(super::super::queue_tests::GiveBack::Checkpoint);
    let cut = WriteQueue::of_the_process().ask().checkpoint(connection)?;
    #[cfg(test)]
    super::super::queue_tests::gave(super::super::queue_tests::GiveBack::Checkpoint);
    Ok(cut)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
