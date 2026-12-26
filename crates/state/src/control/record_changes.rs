//! The stored result of each change of records through the API.
//!
//! One row for each key of a caller: the command it names, what the request was, its result and
//! the answer that the route sent. A repeat of the key gets that answer again. The meaning of the
//! outcomes, the rules and the body belongs to `config` and `api`. This store holds them, and
//! holds each column to the result that needs it.

#[cfg(test)]
mod admission;
mod audit;
#[cfg(test)]
mod era;
mod era_move;
#[cfg(test)]
mod fresh_copy;
mod insert;
mod kinds;
mod placed;
mod prune;
#[cfg(test)]
mod quotas;
mod rebuild;
mod settle;
mod stored;

pub use audit::{JournalBases, JournalSpan};
pub use insert::{
    RecordAdmission, RecordBound, RecordClass, RecordLimits, RecordOverQuota, RecordQuota,
    RecordRequest, RecordStart, RecordStarted,
};
pub use placed::{PlacedRecordChange, PlacedResult};
pub use prune::MAX_PRUNE_ROWS;
pub(super) use rebuild::{MIGRATION_23, give_back};
pub use settle::{RecordSettlement, SettledRecordChange};

pub use kinds::{
    AnswerBody, Excerpt, LinePlace, MAX_ANSWER, MAX_EXCERPT, MAX_RECORD_LINES, ProblemStatus,
    RECORD_CHANGE_WINDOW, RecordChange, RecordCounts, RecordKey, RecordKind, RecordList,
    RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled,
    RecordsVersion, RefusedLine,
};

/// Migration 9: the table and its `CHECK`s.
///
/// The row is keyed by the key id, which names one caller and one key. `command` names the row of
/// `commands`, and its id holds the key id, so no other command can take it. `revision` is the
/// revision that the change read.
///
/// The `CHECK`s make each column `NOT NULL` where its result needs it, and `NULL` where it does
/// not:
///
/// | Result      | Place | Outcomes, serial | Version  | Refusal | Answer, settled |
/// | ----------- | ----- | ---------------- | -------- | ------- | --------------- |
/// | `pending`   | yes   | yes              | no       | no      | no              |
/// | `applied`   | yes   | yes              | optional | no      | yes, 200        |
/// | `unchanged` | no    | yes              | yes      | no      | yes, 200        |
/// | `not_held`  | no    | no               | no       | no      | yes, 404        |
/// | `refused`   | no    | no               | no       | yes     | yes, 400 to 599 |
/// | `failed`    | yes   | no               | no       | no      | yes, 400 to 599 |
/// | `unknown`   | yes   | no               | no       | no      | yes, 500        |
///
/// The place is the journal and the sequence that the append meant. Only `applied` writes it to
/// `journal_places` and `journal_highest` as a witness. For `failed` and `unknown` it is audit, so
/// a frame that never landed never reads as history. An `applied` row from a recovery that cannot
/// read the record of its revision has no version. A refusal names its rule, and the list, the
/// index and the excerpt of the line where one line caused it.
///
/// The answer is the status and the body. Its `ETag` is the version as a strong tag, `"` and the
/// 32 hex digits in lowercase and `"`, so the row keeps no tag of its own: a tag that names
/// another version cannot be stored. No answer is a `429` or a `503`, because those say "send it
/// again" and record no row.
///
/// The bounds, each counted in octets:
/// - the precondition: the field lines of `If-Match` joined with `, `, 1 to 1,024 octets, the
///   visible ASCII of the tags with a space or a tab between them, and a visible octet first and
///   last. The route bounds the same joined value, so a request that passes the route fits.
/// - the caller of 1 to 255 octets, a rule of 1 to 64 of `a` to `z`, `0` to `9` and `-`, 1 to
///   1,000 outcomes, an excerpt of at most 200 octets, and a body of at most 16 KiB.
///
/// No text holds a NUL, which the length and the `GLOB` of SQLite would stop at. The foreign key
/// has no cascade, so nothing deletes the row of a command while it has one here.
pub(super) const MIGRATION_9: &str = "
    CREATE TABLE record_changes (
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
        list          TEXT    CHECK (list IN ('add', 'remove', 'turn_off', 'turn_on', 'set_ttl')),
        line          INTEGER CHECK (line BETWEEN 0 AND 999),
        excerpt       TEXT    CHECK (length(CAST(excerpt AS BLOB)) <= 200
                                     AND instr(excerpt, char(0)) = 0),
        status        INTEGER CHECK (status BETWEEN 200 AND 599 AND status NOT IN (429, 503)),
        body          BLOB    CHECK (length(body) <= 16384),
        CHECK ((result IN ('pending', 'applied', 'failed', 'unknown')) = (journal IS NOT NULL)),
        CHECK ((journal IS NULL) = (sequence IS NULL)),
        CHECK ((result IN ('pending', 'applied', 'unchanged')) = (outcomes IS NOT NULL)),
        CHECK ((outcomes IS NULL) = (serial IS NULL)),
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
        FOREIGN KEY (command) REFERENCES commands (id)
    ) STRICT;
";

/// Migration 10: the triggers of `record_changes`.
///
/// No method moves the state of a command that has a row in `record_changes`, but through its
/// result, and a pending row stays until it settles. The triggers hold that, and a test reads them
/// after the last migration, because a rebuild of a table drops its triggers:
/// - `record_change_starts_unsettled` refuses an insert of `applied`, `failed` or `unknown`,
///   because those come after a pending row alone. Its command must be there already, of origin
///   `api`, with no revision and no generation, at the state and the problem that follow the
///   result, with exactly one zone in `command_zones` and no place in `journal_places`. A key or a
///   command that a row holds is refused too, so an `INSERT OR REPLACE` never takes a row away.
/// - `record_change_settles_once` refuses a change of a row that is settled. A pending row settles
///   as `applied`, `failed` or `unknown`, at its own place, with its key, its command and its
///   request as they were. An `applied` row keeps the outcomes and the serial of its pending row,
///   and needs the place of its command in `journal_places` at its place first, with the highest
///   sequence of the journal at or past it. A `failed` or an `unknown` row needs no place of its
///   command there.
/// - `record_change_pending_stays` refuses a delete of a pending row. A settled row can go, as
///   the prune and the insert of an expired key take it.
/// - `record_change_state_follows_result` refuses a change of a command with a row: a state or a
///   problem that does not follow the result, and any change of its id, its origin, its revision
///   or its generation. The state follows `received` for `pending`, `activated` for `applied` and
///   `unchanged`, and `failed` with a problem for the rest. The problem of `unknown` starts with
///   "the outcome is not known", so the audit does not say that the change failed.
/// - `record_change_zone_stays_on_insert`, `_on_update` and `_on_delete` refuse a change of
///   `command_zones` for a command with a row, before or after the change, so it keeps its one
///   zone.
/// - `record_change_place_on_insert`, `_on_update` and `_on_delete` hold `journal_places` for a
///   command with a row. A pending row takes its own place alone, before it settles `applied`.
///   No other place goes in for it, the place of an `applied` row stays, and no insert takes the
///   place of a row away by a replace.
///
/// Three rules hold a row: the state, the settled result, and the insert. These triggers hold those
/// and more: the command, its zone, its places, and the pending row.
///
/// So a settled row is frozen. A settlement that comes again reads the row and compares it, and
/// a restore closes the window of a row by a delete or by a mark outside the row.
///
/// The state follows the result in one direction alone. SQLite cannot check at the commit, so a
/// transaction that settles a row and commits without the state of its command leaves that command
/// at `received`. `settle_record_change` writes both in one transaction, and the start finds such
/// a command and moves it to the state that follows its result.
pub(super) const MIGRATION_10: &str = "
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
        OR (NEW.result IN ('pending', 'applied')
            AND (NEW.outcomes IS NOT OLD.outcomes OR NEW.serial IS NOT OLD.serial))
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
";

/// Migration 11: what the quotas of record changes count, the era of a restore, and the indexes of
/// the counts, of the prune of the window and of the bound of the audit. Every statement of it is
/// here, so no later change of the stack edits a migration that a ledger may have recorded. The
/// queries that read the indexes are in `insert.rs`, `prune.rs` and `audit.rs`.
///
/// - `counts_shared_quotas` says whether a row counts against the quotas of its zone and of the
///   server, as config decides at the start: a caller of the socket and an account with the role
///   `admin` count against their own caller quotas alone. A row from before is counted (1).
/// - `era` is the era of the row, and `record_change_era` holds the current era, in one row. A row
///   of an earlier era never answers and is new to a start. A row from before is of era 1. The era
///   of a row never changes, the row starts in the current era, and the current era only moves up:
///   no update moves it down, no delete takes it, and no insert, `INSERT OR REPLACE` included,
///   puts another row in, because a replace fires no trigger of a delete. A restore moves it up
///   (`era_move.rs`).
/// - The indexes of the counts of the quotas: the rows of a caller, and the journal rows that
///   count against the shared quotas, whose index holds each of them, so the count of the server
///   reads no row of the table. A flag that is not the integer 0 counts, so a damaged one, a real
///   0.0 or a NULL included, counts against more quotas, not fewer.
/// - The index of the window: the settled rows by era, time and key, so the prune seeks the rows
///   of an earlier era, and the rows of the current era past the window, each in its order, and
///   reads no row that it keeps on the way.
/// - The indexes of the bound of the audit: the pending rows by their command, which count as
///   pinned, and the commands of record changes by the time they came and their id, which the
///   count of the audit reads and its prune walks oldest first.
pub(super) const MIGRATION_11: &str = "
    ALTER TABLE record_changes ADD COLUMN counts_shared_quotas INTEGER NOT NULL DEFAULT 1
      CHECK (counts_shared_quotas IN (0, 1));
    ALTER TABLE record_changes ADD COLUMN era INTEGER NOT NULL DEFAULT 1 CHECK (era >= 1);
    CREATE TABLE record_change_era (
        id   INTEGER PRIMARY KEY CHECK (id = 1),
        era  INTEGER NOT NULL CHECK (era >= 1)
    ) STRICT;
    INSERT INTO record_change_era (id, era) VALUES (1, 1);
    CREATE INDEX record_changes_caller ON record_changes (caller, era, settled_at)
      WHERE settled_at IS NOT NULL;
    CREATE INDEX record_changes_shared
      ON record_changes (era, settled_at, counts_shared_quotas, result)
      WHERE NOT (typeof(counts_shared_quotas) = 'integer' AND counts_shared_quotas = 0)
        AND result IN ('applied', 'failed', 'unknown');
    CREATE INDEX record_changes_window ON record_changes (era, settled_at, key_id)
      WHERE settled_at IS NOT NULL;
    CREATE INDEX record_changes_pending ON record_changes (command) WHERE result = 'pending';
    CREATE INDEX commands_records_audit ON commands (received_at, id)
      WHERE id GLOB 'records:*';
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
    CREATE TRIGGER record_change_era_starts_once
      BEFORE INSERT ON record_change_era
    BEGIN
      SELECT RAISE(ABORT, 'the era of record changes moves up alone');
    END;
    CREATE TRIGGER record_change_era_moves_up
      BEFORE UPDATE ON record_change_era
      WHEN NEW.era <= OLD.era OR NEW.id IS NOT OLD.id
    BEGIN
      SELECT RAISE(ABORT, 'the era of record changes moves up alone');
    END;
    CREATE TRIGGER record_change_era_stays
      BEFORE DELETE ON record_change_era
    BEGIN
      SELECT RAISE(ABORT, 'the era of record changes moves up alone');
    END;
";

/// Migration 12: the audit of record changes, kept whole by the ledger.
///
/// - A ledger that holds a command with the prefix `records:` that is not a command of a record
///   change, of origin `api` with no revision and no generation, stops the migration, which names
///   up to 20 of them. The server does not start until an operator moves them, because the audit
///   would take them for its own, and the prefix rule below would hold them still.
/// - The prefix `records:` is for the commands of record changes alone: an insert of a command
///   with it is refused where it is of another origin than `api`, has a revision or a generation,
///   or takes the id of a command that is there, as `INSERT OR REPLACE` would. An update refuses a
///   change of the id or the origin of such a command, either way, and a revision or a generation.
/// - `record_audit` holds the count of the commands of the audit, in one row, which triggers on
///   `commands` keep exact, so a start reads it at once. No insert and no delete take the row.
/// - `journal_places_damaged` holds each place that does not read, a journal id that is not 16
///   octets or a sequence below 0, so the count of pinned commands finds them, though no seek of
///   a journal reaches them.
pub(super) const MIGRATION_12: &str = "
    CREATE TEMP TABLE record_audit_check (found TEXT);
    CREATE TEMP TRIGGER record_audit_check_refuses
      BEFORE INSERT ON record_audit_check
    BEGIN
      SELECT RAISE(ABORT, 'the prefix records: is for record changes, and these commands of the '
                          || 'ledger have it: ' || NEW.found
                          || '. Move them out of the part control of state.sqlite, then start '
                          || 'again');
    END;
    INSERT INTO record_audit_check
      SELECT group_concat(id, ', ') FROM (
        SELECT id FROM commands
         WHERE id GLOB 'records:*'
           AND NOT (origin IS 'api' AND revision IS NULL AND generation IS NULL)
         ORDER BY id LIMIT 20)
      HAVING count(*) > 0;
    DROP TRIGGER temp.record_audit_check_refuses;
    DROP TABLE temp.record_audit_check;
    CREATE TRIGGER record_command_is_a_record_change
      BEFORE INSERT ON commands
      WHEN NEW.id GLOB 'records:*'
       AND (NEW.origin IS NOT 'api' OR NEW.revision IS NOT NULL OR NEW.generation IS NOT NULL
            OR EXISTS (SELECT 1 FROM commands WHERE id = NEW.id))
    BEGIN
      SELECT RAISE(ABORT, 'the prefix records: is for the commands of record changes');
    END;
    CREATE TRIGGER record_command_keeps_its_id
      BEFORE UPDATE ON commands
      WHEN (OLD.id GLOB 'records:*' OR NEW.id GLOB 'records:*')
       AND (NEW.id IS NOT OLD.id OR NEW.origin IS NOT OLD.origin
            OR NEW.revision IS NOT NULL OR NEW.generation IS NOT NULL)
    BEGIN
      SELECT RAISE(ABORT, 'the prefix records: is for the commands of record changes');
    END;
    CREATE TABLE record_audit (
        id        INTEGER PRIMARY KEY CHECK (id = 1),
        commands  INTEGER NOT NULL CHECK (commands >= 0)
    ) STRICT;
    INSERT INTO record_audit (id, commands)
      SELECT 1, count(*) FROM commands WHERE id GLOB 'records:*';
    CREATE TRIGGER record_audit_starts_once
      BEFORE INSERT ON record_audit
    BEGIN
      SELECT RAISE(ABORT, 'the triggers of commands keep the count of the audit');
    END;
    CREATE TRIGGER record_audit_stays
      BEFORE DELETE ON record_audit
    BEGIN
      SELECT RAISE(ABORT, 'the triggers of commands keep the count of the audit');
    END;
    CREATE TRIGGER record_audit_on_insert
      AFTER INSERT ON commands
      WHEN NEW.id GLOB 'records:*'
    BEGIN
      UPDATE record_audit SET commands = commands + 1 WHERE id = 1;
    END;
    CREATE TRIGGER record_audit_on_delete
      AFTER DELETE ON commands
      WHEN OLD.id GLOB 'records:*'
    BEGIN
      UPDATE record_audit SET commands = commands - 1 WHERE id = 1;
    END;
    CREATE INDEX journal_places_damaged ON journal_places (command)
      WHERE length(journal) <> 16 OR sequence < 0;
";

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(super) mod tests {
    use rusqlite::Connection;
    use tadoru_core::UnixSeconds;

    use super::super::{ControlStore, Durability, MIGRATIONS, hex, open};
    use crate::state_file::STATE_FILE as FILE;
    use tadoru_core::{CommandId, CommandState};

    pub(super) const RESULTS: [&str; 7] = [
        "pending",
        "applied",
        "unchanged",
        "not_held",
        "refused",
        "failed",
        "unknown",
    ];

    /// The columns that a result can leave empty, each with a value that its `CHECK` takes.
    pub(super) const OPTIONAL: [(&str, &str); 12] = [
        ("settled_at", "100"),
        ("journal", "x'07070707070707070707070707070707'"),
        ("sequence", "3"),
        ("outcomes", "x'0001'"),
        ("serial", "2026102001"),
        ("version", "x'05050505050505050505050505050505'"),
        ("rule", "'lifetime-differs'"),
        ("list", "'add'"),
        ("line", "1"),
        ("excerpt", "'www.example.com. IN A 192.0.2.1'"),
        ("status", "STATUS"),
        ("body", "x'7b7d'"),
    ];

    /// The two kinds of a row (migration 23).
    const KINDS: [&str; 2] = ["change", "import"];

    /// The counts of a row of an import, each of which a shape holds or leaves empty on its own.
    const COUNTS: [&str; 4] = ["added", "removed", "in_effect", "skipped"];

    /// Whether the set `mask` of [`COUNTS`] holds the count `name`.
    fn counts_hold(mask: u32, name: &str) -> bool {
        COUNTS
            .iter()
            .position(|count| *count == name)
            .is_some_and(|index| mask & (1 << index) != 0)
    }

    /// Whether `result` is one that holds what the change did: the outcomes of a change, or the
    /// counts of an import, and a serial.
    fn counted(result: &str) -> bool {
        matches!(result, "pending" | "applied" | "unchanged")
    }

    /// The set of [`COUNTS`] that a row of `kind` at `result` holds: all four for an import that
    /// holds what it did, and none otherwise.
    fn counts_of(kind: &str, result: &str) -> u32 {
        match kind == "import" && counted(result) {
            true => 0b1111,
            false => 0,
        }
    }

    /// Whether a change row of `result` with the columns of `has` is one that the table keeps.
    pub(super) fn allowed(result: &str, has: impl Fn(&str) -> bool) -> bool {
        allowed_of("change", result, has)
    }

    /// Whether a row of `kind` and `result` with the columns of `has` is one that the table keeps,
    /// by the table of the stored result and of an import, written out apart from the `CHECK`s. An
    /// import holds its four counts where a change holds its outcomes.
    fn allowed_of(kind: &str, result: &str, has: impl Fn(&str) -> bool) -> bool {
        let wrote = matches!(result, "pending" | "applied" | "failed" | "unknown");
        let counted = counted(result);
        let import = kind == "import";
        let version = match result {
            "unchanged" => has("version"),
            "applied" => true,
            _ => !has("version"),
        };
        let refusal = (result == "refused") == has("rule")
            && has("list") == has("line")
            && has("list") == has("excerpt")
            && (has("rule") || !has("list"));
        let answered = result != "pending";
        has("journal") == wrote
            && has("sequence") == wrote
            && has("outcomes") == (counted && !import)
            && COUNTS.iter().all(|count| has(count) == (counted && import))
            && has("serial") == counted
            && version
            && refusal
            && has("status") == answered
            && has("body") == answered
            && has("settled_at") == answered
    }

    fn status_of(result: &str) -> &'static str {
        match result {
            "not_held" => "404",
            "refused" | "failed" => "422",
            "unknown" => "500",
            _ => "200",
        }
    }

    pub(super) fn key(octet: u8) -> [u8; 16] {
        [octet; 16]
    }

    pub(super) fn command_of(key: [u8; 16]) -> String {
        format!("records:{}:{}", hex(&key), "ab".repeat(16))
    }

    /// The SQL of a row of `record_changes` under the key of `octet`, with `columns` beside the
    /// columns that every row holds. A column of `columns` that is there already, one that every
    /// row holds or one named before, takes the value given last.
    pub(super) fn row_sql(octet: u8, result: &str, columns: &[(&str, String)]) -> String {
        let key = key(octet);
        let mut names = vec![
            "key_id",
            "command",
            "caller",
            "fingerprint",
            "revision",
            "result",
        ];
        let mut values = vec![
            format!("x'{}'", hex(&key)),
            format!("'{}'", command_of(key)),
            "'account-1'".to_string(),
            format!("x'{}'", "11".repeat(32)),
            "4".to_string(),
            format!("'{result}'"),
        ];
        for (name, value) in columns {
            match names.iter().position(|known| known == name) {
                Some(index) => values[index] = value.clone(),
                None => {
                    names.push(name);
                    values.push(value.clone());
                }
            }
        }
        format!(
            "INSERT INTO record_changes ({}) VALUES ({})",
            names.join(", "),
            values.join(", ")
        )
    }

    /// Whether the set `mask` of [`OPTIONAL`] holds the column `name`.
    pub(super) fn holds(mask: u32, name: &str) -> bool {
        OPTIONAL
            .iter()
            .position(|(column, _)| *column == name)
            .is_some_and(|index| mask & (1 << index) != 0)
    }

    /// The columns of the set `mask`, with the status of `result`.
    pub(super) fn columns_of(result: &str, mask: u32) -> Vec<(&'static str, String)> {
        OPTIONAL
            .iter()
            .filter(|(name, _)| holds(mask, name))
            .map(|(name, value)| (*name, value.replace("STATUS", status_of(result))))
            .collect()
    }

    /// The columns of the smallest change row of `result` that [`allowed`] takes: each that its
    /// result needs, and no other.
    pub(super) fn whole(result: &str) -> Vec<(&'static str, String)> {
        whole_of("change", result)
    }

    /// The columns of a row of `kind` and `result` with the set `mask` of [`OPTIONAL`] and the set
    /// `counts` of [`COUNTS`]: its kind, a list that its kind can name, and each count at 0.
    fn shape(kind: &str, result: &str, mask: u32, counts: u32) -> Vec<(&'static str, String)> {
        let mut columns = columns_of(result, mask);
        if kind == "import" {
            for (name, value) in &mut columns {
                if *name == "list" {
                    *value = "'file'".to_string();
                }
            }
        }
        columns.push(("kind", format!("'{kind}'")));
        columns.extend(
            COUNTS
                .iter()
                .filter(|count| counts_hold(counts, count))
                .map(|count| (*count, "0".to_string())),
        );
        columns
    }

    /// The smallest set of [`OPTIONAL`] of a row of `kind` and `result` that [`allowed_of`]
    /// takes, with the counts that its kind needs.
    fn smallest(kind: &str, result: &str) -> u32 {
        let counts = counts_of(kind, result);
        (0u32..(1 << OPTIONAL.len()))
            .filter(|mask| {
                allowed_of(kind, result, |name| {
                    holds(*mask, name) || counts_hold(counts, name)
                })
            })
            .min_by_key(|mask| mask.count_ones())
            .unwrap()
    }

    /// The columns of the smallest row of `kind` and `result`.
    pub(super) fn whole_of(kind: &str, result: &str) -> Vec<(&'static str, String)> {
        let mut columns = shape(
            kind,
            result,
            smallest(kind, result),
            counts_of(kind, result),
        );
        if kind == "change" {
            columns.retain(|(name, _)| *name != "kind");
        }
        columns
    }

    /// [`whole_of`], and for a refusal the list, the index and the excerpt of its line, which come
    /// together: `add` for a change, and `file` for an import.
    pub(super) fn with_line(kind: &str, result: &str) -> Vec<(&'static str, String)> {
        let mut columns = whole_of(kind, result);
        if result == "refused" {
            let list = match kind {
                "import" => "'file'",
                _ => "'add'",
            };
            columns.extend([
                ("list", list.to_string()),
                ("line", "1".to_string()),
                ("excerpt", "'a line'".to_string()),
            ]);
        }
        columns
    }

    /// The ledger as the last migration leaves it, with the foreign keys off and the trigger of
    /// the insert dropped, so a row reaches the `CHECK`s alone. It writes in one transaction that
    /// it never commits, and syncs nothing, because a test writes many rows.
    fn checks_alone() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let connection = open(&dir.path().join(FILE), Durability::Flush, MIGRATIONS).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 PRAGMA synchronous = OFF;
                 DROP TRIGGER IF EXISTS record_change_starts_unsettled;
                 BEGIN;",
            )
            .unwrap();
        (dir, connection)
    }

    /// Insert `sql` and take it back, so the next insert meets an empty table.
    fn try_insert(connection: &Connection, sql: &str) -> rusqlite::Result<usize> {
        connection.execute_batch("SAVEPOINT one").unwrap();
        let inserted = connection.execute(sql, []);
        connection
            .execute_batch("ROLLBACK TO one; RELEASE one")
            .unwrap();
        inserted
    }

    /// Every kind and every result with every set of the columns that a result can leave empty,
    /// with the counts that the kind needs: the table keeps the row where the table of the
    /// decision says so, and refuses it otherwise.
    #[test]
    fn each_column_is_there_where_its_result_needs_it() {
        let (_dir, connection) = checks_alone();
        for kind in KINDS {
            let mut kept = [0usize; RESULTS.len()];
            for (index, result) in RESULTS.into_iter().enumerate() {
                let counts = counts_of(kind, result);
                for mask in 0u32..(1 << OPTIONAL.len()) {
                    let has = |name: &str| holds(mask, name) || counts_hold(counts, name);
                    let columns = shape(kind, result, mask, counts);
                    let inserted = try_insert(&connection, &row_sql(1, result, &columns));
                    assert_eq!(
                        inserted.is_ok(),
                        allowed_of(kind, result, has),
                        "{kind} {result} with {columns:?}: {inserted:?}"
                    );
                    kept[index] += usize::from(inserted.is_ok());
                }
            }
            // Each result keeps at least its whole row, so the test cannot pass by refusing all.
            assert!(kept.iter().all(|count| *count > 0), "{kind}: {kept:?}");
        }
    }

    /// Each of the 16 sets of the four counts, each count on its own, for each kind and each
    /// result, beside the smallest row of that kind and result. An import that
    /// holds what it did keeps all four and no other set, and every other row keeps none.
    #[test]
    fn the_counts_come_all_four_or_none() {
        let (_dir, connection) = checks_alone();
        for kind in KINDS {
            for result in RESULTS {
                let mask = smallest(kind, result);
                let mut kept = Vec::new();
                for counts in 0u32..(1 << COUNTS.len()) {
                    let has = |name: &str| holds(mask, name) || counts_hold(counts, name);
                    let columns = shape(kind, result, mask, counts);
                    let inserted = try_insert(&connection, &row_sql(1, result, &columns));
                    assert_eq!(
                        inserted.is_ok(),
                        allowed_of(kind, result, has),
                        "{kind} {result} with {columns:?}: {inserted:?}"
                    );
                    if inserted.is_ok() {
                        kept.push(counts);
                    }
                }
                assert_eq!(kept, [counts_of(kind, result)], "{kind} {result}");
            }
        }
    }

    /// Whether `error` is a refusal of a `CHECK` whose text holds `rule`.
    fn refused_by(error: &rusqlite::Error, rule: &str) -> bool {
        matches!(
            error,
            rusqlite::Error::SqliteFailure(failure, Some(message))
                if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
                    && message.contains(rule)
        )
    }

    /// The bound pairs of [`each_column_holds_its_bounds`], one a line: the result, the column, the
    /// value, and the text of the `CHECK` that refuses it, or `kept` where the table keeps it. A
    /// result `import:<result>` is of a row of an import, and any other of a change. A
    /// value `A<n>` is a text of `n` octets, `B<n>` a blob of `n` octets, `K<n>` the command id of
    /// the key of `n`, `X<i>=<c>` the command id of the key of 1 with octet `i` made `c`, or a NUL
    /// for `NUL`, and `Q<n>` a quoted tag of `n` octets in all. Any other value is SQL.
    const BOUNDS: &str = "
        refused | key_id | B15 | length(key_id) = 16
        refused | key_id | B17 | length(key_id) = 16
        refused | command | K2 | length(CAST(command
        refused | command | X7=z | length(CAST(command
        refused | command | X40=; | length(CAST(command
        refused | command | X41=A | length(CAST(command
        refused | command | X41=g | length(CAST(command
        refused | command | X50=NUL | length(CAST(command
        refused | caller | A0 | length(CAST(caller
        refused | caller | A1 | kept
        refused | caller | A255 | kept
        refused | caller | A256 | length(CAST(caller
        refused | caller | 'a' || char(0) || 'b' | length(CAST(caller
        refused | fingerprint | B31 | length(fingerprint) = 32
        refused | precondition | '' | length(CAST(precondition
        refused | precondition | '*' | kept
        refused | precondition | '!~' | kept
        refused | precondition | Q1024 | kept
        refused | precondition | Q1025 | length(CAST(precondition
        refused | precondition | '\"a\", \"b\"' | kept
        refused | precondition | '\"a\",' || char(9) || '\"b\"' | kept
        refused | precondition | ' \"a\"' | length(CAST(precondition
        refused | precondition | '\"a\" ' | length(CAST(precondition
        refused | precondition | '\"a\"' || char(10) | length(CAST(precondition
        refused | precondition | '\"a' || char(0) || '\"' | length(CAST(precondition
        refused | precondition | '\"a' || char(127) || '\"' | length(CAST(precondition
        refused | precondition | '\"é\"' | length(CAST(precondition
        refused | revision | 1 | kept
        refused | revision | 0 | revision >= 1
        refused | result | 'other' | result IN
        refused | rule | A1 | kept
        refused | rule | A64 | kept
        refused | rule | A65 | length(CAST(rule
        refused | rule | 'Lifetime' | length(CAST(rule
        refused | rule | 'a' || char(0) | length(CAST(rule
        refused | list | 'add' | kept
        refused | list | 'remove' | kept
        refused | list | 'turn_off' | kept
        refused | list | 'turn_on' | kept
        refused | list | 'set_ttl' | kept
        refused | list | 'replace' | kept
        refused | list | 'notes' | kept
        refused | list | 'file' | list IS NULL OR (list = 'file') = (kind = 'import')
        refused | list | 'other' | list IN
        refused | line | 0 | kept
        refused | line | 999 | kept
        refused | line | -1 | line BETWEEN 0 AND 999
        refused | line | 1000 | line BETWEEN 0 AND 999
        refused | kind | 'other' | kind IN
        refused | kind | 'Change' | kind IN
        pending | added | 0 | (kind = 'import' AND result
        import:refused | list | 'file' | kept
        import:refused | list | 'add' | list IS NULL OR (list = 'file') = (kind = 'import')
        import:refused | list | 'notes' | list IS NULL OR (list = 'file') = (kind = 'import')
        import:refused | line | 0 | line BETWEEN 1 AND 4294967295
        import:refused | line | 1 | kept
        import:refused | line | 5000 | kept
        import:refused | line | 4294967295 | kept
        import:refused | line | 4294967296 | line BETWEEN 1 AND 4294967295
        import:refused | added | 0 | (kind = 'import' AND result
        import:pending | added | 0 | kept
        import:pending | added | 4294967295 | kept
        import:pending | added | -1 | added BETWEEN 0 AND 4294967295
        import:pending | added | 4294967296 | added BETWEEN 0 AND 4294967295
        import:pending | removed | 4294967295 | kept
        import:pending | removed | -1 | removed BETWEEN 0 AND 4294967295
        import:pending | removed | 4294967296 | removed BETWEEN 0 AND 4294967295
        import:pending | in_effect | 4294967295 | kept
        import:pending | in_effect | -1 | in_effect BETWEEN 0 AND 4294967295
        import:pending | in_effect | 4294967296 | in_effect BETWEEN 0 AND 4294967295
        import:pending | skipped | 4294967295 | kept
        import:pending | skipped | -1 | skipped BETWEEN 0 AND 4294967295
        import:pending | skipped | 4294967296 | skipped BETWEEN 0 AND 4294967295
        import:pending | outcomes | B1 | (kind = 'change' AND result
        import:pending | serial | NULL | (result IN ('pending', 'applied', 'unchanged')) = (serial
        import:applied | added | 7 | kept
        import:applied | removed | 3 | kept
        import:unchanged | in_effect | 5 | kept
        import:unchanged | skipped | 5 | kept
        import:unchanged | added | 1 | result <> 'unchanged' OR kind <> 'import'
        import:unchanged | removed | 1 | result <> 'unchanged' OR kind <> 'import'
        refused | excerpt | A198 || 'é' | kept
        refused | excerpt | A199 || 'é' | length(CAST(excerpt
        refused | excerpt | 'a' || char(0) | length(CAST(excerpt
        refused | status | 400 | kept
        refused | status | 599 | kept
        refused | status | 399 | result NOT IN ('refused', 'failed')
        refused | status | 600 | status BETWEEN 200 AND 599
        refused | status | 429 | status BETWEEN 200 AND 599
        failed | status | 500 | kept
        failed | status | 503 | status BETWEEN 200 AND 599
        refused | body | B16384 | kept
        refused | body | B16385 | length(body) <= 16384
        applied | status | 201 | result NOT IN ('applied', 'unchanged')
        unknown | status | 501 | result <> 'unknown'
        not_held | status | 409 | result <> 'not_held'
        unchanged | version | B15 | length(version) = 16
        unchanged | version | B17 | length(version) = 16
        pending | outcomes | B1 | kept
        pending | outcomes | B1000 | kept
        pending | outcomes | B0 | length(outcomes) BETWEEN 1 AND 1000
        pending | outcomes | B1001 | length(outcomes) BETWEEN 1 AND 1000
        pending | serial | 0 | kept
        pending | serial | 4294967295 | kept
        pending | serial | -1 | serial BETWEEN 0 AND 4294967295
        pending | serial | 4294967296 | serial BETWEEN 0 AND 4294967295
        pending | sequence | 0 | kept
        pending | sequence | -1 | sequence >= 0
        pending | journal | B15 | length(journal) = 16
    ";

    /// The SQL of a value of [`BOUNDS`].
    fn bound_value(value: &str) -> String {
        let (head, tail) = value.split_once(' ').unwrap_or((value, ""));
        let count = |prefix: &str| head.strip_prefix(prefix)?.parse::<usize>().ok();
        let head = if let Some(octets) = count("A") {
            format!("'{}'", "a".repeat(octets))
        } else if let Some(octets) = count("B") {
            format!("x'{}'", "00".repeat(octets))
        } else if let Some(octet) = count("K") {
            format!("'{}'", command_of(key(u8::try_from(octet).unwrap())))
        } else if let Some((at, with)) =
            head.strip_prefix('X').and_then(|rest| rest.split_once('='))
        {
            let at: usize = at.parse().unwrap();
            let command = command_of(key(1));
            let with = if with == "NUL" {
                "' || char(0) || '"
            } else {
                with
            };
            format!("'{}{with}{}'", &command[..at], &command[at + 1..])
        } else if let Some(octets) = count("Q") {
            format!("'\"{}\"'", "a".repeat(octets - 2))
        } else {
            head.to_string()
        };
        format!("{head} {tail}")
    }

    /// Each bound of each column, as a pair: a value just inside, which the table keeps, and a
    /// value just outside, which the `CHECK` of that bound refuses.
    #[test]
    fn each_column_holds_its_bounds() {
        let (_dir, connection) = checks_alone();
        for line in BOUNDS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let parts: Vec<&str> = line.split(" | ").collect();
            let [result, column, value, rule] = parts[..] else {
                panic!("{line}");
            };
            let (kind, result) = result.split_once(':').unwrap_or(("change", result));
            let mut columns = with_line(kind, result);
            columns.push((column, bound_value(value)));
            let inserted = try_insert(&connection, &row_sql(1, result, &columns));
            match rule {
                "kept" => {
                    inserted.unwrap_or_else(|error| panic!("{line}: {error}"));
                }
                rule => {
                    let error = inserted.unwrap_err();
                    assert!(refused_by(&error, rule), "{line}: {error}");
                }
            }
        }
    }

    /// Drop the triggers of migration 12 that keep the prefix `records:` for record changes, so a
    /// test of the rules of migration 10 writes a command that breaks one of those alone.
    pub(super) fn without_the_prefix_rule(store: &ControlStore) {
        store
            .lock_for_tests()
            .execute_batch(
                "DROP TRIGGER record_command_is_a_record_change;
                 DROP TRIGGER record_command_keeps_its_id;",
            )
            .unwrap();
    }

    pub(super) fn insert_command(
        store: &ControlStore,
        id: &str,
        state: &str,
        problem: Option<&str>,
    ) {
        let connection = store.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, origin, actor, summary, state, problem, received_at)
                 VALUES (?1, 'api', 'operator', 'a change of records', ?2, ?3, 100)",
                rusqlite::params![id, state, problem],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
                [id],
            )
            .unwrap();
    }

    fn state_of(store: &ControlStore, id: &str) -> String {
        store
            .lock_for_tests()
            .query_row("SELECT state FROM commands WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .unwrap()
    }

    /// The message of the trigger that refused `done`.
    pub(super) fn raised(done: rusqlite::Result<usize>) -> String {
        match done {
            Err(rusqlite::Error::SqliteFailure(failure, Some(message)))
                if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER =>
            {
                message
            }
            other => panic!("no trigger refused it: {other:?}"),
        }
    }

    const STARTS: &str = "a record change starts pending or settled with no journal";
    const SETTLES: &str = "a record change settles once, at its own place";
    const FOLLOWS: &str = "the state of a record change follows its result";
    const STAYS: &str = "a pending record change stays until it settles";
    const ZONE: &str = "the zone of a record change stays";
    const PLACE: &str = "the place of a record change is its own";

    /// An insert is pending or settled with no journal, after its command: of origin `api`, with
    /// no revision and no generation, at the state that follows the result, with one zone. A key
    /// or a command that a row holds is refused, so a replace takes no row away.
    #[test]
    fn a_record_change_starts_unsettled_after_its_command() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        // The rules of migration 10 alone: the prefix rule of migration 12 comes first otherwise.
        without_the_prefix_rule(&store);
        let insert = |octet: u8, result: &str| {
            store
                .lock_for_tests()
                .execute(&row_sql(octet, result, &whole(result)), [])
        };
        for (octet, result) in [(1, "applied"), (2, "failed"), (3, "unknown")] {
            insert_command(&store, &command_of(key(octet)), "failed", Some("x"));
            assert_eq!(raised(insert(octet, result)), STARTS, "{result}");
        }
        // Commands that a row cannot name, each refused by the trigger before the foreign key.
        let broken = [
            (
                4,
                "pending",
                "UPDATE commands SET state = 'activated' WHERE id = ?1",
            ),
            (
                5,
                "refused",
                "UPDATE commands SET problem = NULL WHERE id = ?1",
            ),
            (
                6,
                "unchanged",
                "UPDATE commands SET revision = 1 WHERE id = ?1",
            ),
            (
                7,
                "unchanged",
                "UPDATE commands SET generation = x'00' WHERE id = ?1",
            ),
            (
                8,
                "unchanged",
                "UPDATE commands SET origin = 'filesystem' WHERE id = ?1",
            ),
            (
                9,
                "unchanged",
                "DELETE FROM command_zones WHERE command = ?1",
            ),
            (
                10,
                "unchanged",
                "INSERT INTO command_zones VALUES (?1, 'other-test')",
            ),
        ];
        for (octet, result, change) in broken {
            let id = command_of(key(octet));
            let (state, problem) = match result {
                "pending" => ("received", None),
                "refused" => ("failed", Some("x")),
                _ => ("activated", None),
            };
            insert_command(&store, &id, state, problem);
            store.lock_for_tests().execute(change, [&id]).unwrap();
            assert_eq!(raised(insert(octet, result)), STARTS, "{change}");
        }
        assert_eq!(raised(insert(11, "pending")), STARTS, "no command");
        let placed = command_of(key(16));
        insert_command(&store, &placed, "received", None);
        store
            .lock_for_tests()
            .execute(
                "INSERT INTO journal_places (command, journal, sequence) VALUES (?1, x'09090909090909090909090909090909', 1)",
                [&placed],
            )
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            raised(insert(16, "pending")),
            STARTS,
            "a place before the row"
        );
        // Each result that starts a row, after its command.
        for (octet, result, state, problem) in [
            (12, "pending", "received", None),
            (13, "unchanged", "activated", None),
            (14, "not_held", "failed", Some("no zone")),
            (15, "refused", "failed", Some("lifetime-differs")),
        ] {
            insert_command(&store, &command_of(key(octet)), state, problem);
            insert(octet, result).unwrap_or_else(|error| panic!("{result}: {error}"));
        }
        // A replace of a pending row is refused, and the row stays.
        let replace =
            row_sql(12, "pending", &whole("pending")).replace("INSERT", "INSERT OR REPLACE");
        assert_eq!(raised(store.lock_for_tests().execute(&replace, [])), STARTS);
        let pending: i64 = store
            .lock_for_tests()
            .query_row(
                "SELECT count(*) FROM record_changes WHERE result = 'pending'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pending, 1);
    }

    /// The command of a row keeps its id, its origin, no revision, no generation and its one
    /// zone, and its state moves with its result alone, through every method that moves a state.
    /// A pending row stays until it settles, once, at its place: `applied` with the place of its
    /// command there and the highest sequence at or past it, `failed` and `unknown` with none. The
    /// row takes no place but its own, and the place of `applied` stays. A settled row stays as it
    /// is, and can go.
    #[test]
    fn a_record_change_moves_with_its_result_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        // The rules of migration 10 alone: the prefix rule of migration 12 comes first otherwise.
        without_the_prefix_rule(&store);
        let pending = command_of(key(1));
        insert_command(&store, &pending, "received", None);
        store
            .lock_for_tests()
            .execute(&row_sql(1, "pending", &whole("pending")), [])
            .unwrap();
        let run = |sql: &str| store.lock_for_tests().execute(sql, [&pending]);
        let id = CommandId::new(pending.clone()).unwrap();
        let error = store
            .set_state(&id, CommandState::Failed, Some("x"), UnixSeconds::new(200))
            .unwrap_err();
        assert!(error.to_string().contains(FOLLOWS), "{error}");
        nothing_moves_a_pending_command(&store, &id);
        for change in [
            "UPDATE commands SET revision = 9 WHERE id = ?1",
            "UPDATE commands SET generation = x'00' WHERE id = ?1",
            "UPDATE commands SET origin = 'filesystem' WHERE id = ?1",
            "UPDATE commands SET id = 'other' WHERE id = ?1",
        ] {
            assert_eq!(raised(run(change)), FOLLOWS, "{change}");
        }
        for change in [
            "INSERT INTO command_zones VALUES (?1, 'other-test')",
            "UPDATE command_zones SET zone = 'other-test' WHERE command = ?1",
            "DELETE FROM command_zones WHERE command = ?1",
        ] {
            assert_eq!(raised(run(change)), ZONE, "{change}");
        }
        assert_eq!(
            raised(run("DELETE FROM record_changes WHERE command = ?1")),
            STAYS
        );

        // A pending row that moves to a result that does not follow a pending row, away from its
        // place or its request, or to `applied` with no place of its command at its place.
        let settle = "status = 200, body = x'7b7d', settled_at = 1";
        // The highest sequence stands, so the place alone refuses `applied` with no place.
        let journal = "07".repeat(16);
        let stands = format!("INSERT INTO journal_highest VALUES (x'{journal}', 3)");
        store.lock_for_tests().execute(&stands, []).unwrap();
        for change in [
            format!(
                "result = 'unchanged', version = x'{}', {settle}, journal = NULL, sequence = NULL",
                "05".repeat(16)
            ),
            format!("result = 'applied', {settle}, sequence = 4"),
            format!("result = 'applied', {settle}, outcomes = x'01'"),
            "caller = 'account-2'".to_string(),
            "precondition = '*'".to_string(),
            format!("result = 'applied', {settle}"),
        ] {
            let moved = run(&format!(
                "UPDATE record_changes SET {change} WHERE command = ?1"
            ));
            assert_eq!(raised(moved), SETTLES, "{change}");
        }
        let gone = "DELETE FROM journal_highest";
        store.lock_for_tests().execute(gone, []).unwrap();
        let place = |sequence: u8| {
            format!(
                "INSERT INTO journal_places (command, journal, sequence)
                 VALUES (?1, x'{}', {sequence})",
                "07".repeat(16)
            )
        };
        assert_eq!(raised(run(&place(4))), PLACE, "another place of the row");
        let failed = "UPDATE record_changes SET result = 'failed', outcomes = NULL, serial = NULL,
                        status = 500, body = x'7b7d', settled_at = 1 WHERE command = ?1";
        let unknown = failed.replace("'failed'", "'unknown'");

        // `unknown` needs its problem to say so. Taken back with no commit.
        {
            let mut connection = store.lock_for_tests();
            let transaction = connection.transaction().unwrap();
            transaction.execute(&unknown, [&pending]).unwrap();
            let unsaid = transaction.execute(
                "UPDATE commands SET state = 'failed', problem = 'the change failed' WHERE id = ?1",
                [&pending],
            );
            assert_eq!(raised(unsaid), FOLLOWS);
            transaction
                .execute(
                    "UPDATE commands SET state = 'failed',
                       problem = 'the outcome is not known: the sync failed' WHERE id = ?1",
                    [&pending],
                )
                .unwrap();
        }

        // The row takes its own place. Then `applied` needs the highest sequence of the journal at
        // or past it, and `failed` and `unknown` are refused, and the place stays.
        run(&place(3)).unwrap();
        let applied =
            format!("UPDATE record_changes SET result = 'applied', {settle} WHERE command = ?1");
        let highest = |sequence: u8| {
            format!(
                "INSERT OR REPLACE INTO journal_highest (journal, sequence)
                 VALUES (x'{}', {sequence})",
                "07".repeat(16)
            )
        };
        assert_eq!(raised(run(&applied)), SETTLES, "no highest sequence");
        store.lock_for_tests().execute(&highest(2), []).unwrap();
        assert_eq!(raised(run(&applied)), SETTLES, "a highest sequence below");
        assert_eq!(raised(run(failed)), SETTLES, "a place of a failed row");
        assert_eq!(raised(run(&unknown)), SETTLES, "a place of an unknown row");
        let delete = "DELETE FROM journal_places WHERE command = ?1";
        assert_eq!(raised(run(delete)), PLACE, "the place of a pending row");

        // The witnesses, the settlement and the state, in one transaction.
        {
            let mut connection = store.lock_for_tests();
            let transaction = connection.transaction().unwrap();
            transaction.execute(&highest(3), []).unwrap();
            transaction.execute(&applied, [&pending]).unwrap();
            transaction
                .execute(
                    "UPDATE commands SET state = 'activated', finished_at = 200 WHERE id = ?1",
                    [&pending],
                )
                .unwrap();
            transaction.commit().unwrap();
        }
        assert_eq!(state_of(&store, &pending), "activated");
        for change in [
            "result = 'failed'",
            "body = x'00'",
            "settled_at = 300",
            "settled_at = 1",
        ] {
            let moved = run(&format!(
                "UPDATE record_changes SET {change} WHERE command = ?1"
            ));
            assert_eq!(raised(moved), SETTLES, "{change}");
        }
        assert!(
            store
                .set_state(&id, CommandState::Failed, Some("x"), UnixSeconds::new(300))
                .is_err()
        );
        assert_eq!(state_of(&store, &pending), "activated");

        // The witness of `applied` stays, and no other command takes its place by a replace.
        insert_command(&store, "other", "received", None);
        let other = format!(
            "INSERT OR REPLACE INTO journal_places (command, journal, sequence)
             VALUES ('other', x'{}', 3)",
            "07".repeat(16)
        );
        for (change, why) in [
            (place(5), "another place"),
            (delete.to_string(), "a delete"),
            (
                "UPDATE journal_places SET sequence = 6 WHERE command = ?1".to_string(),
                "a move",
            ),
        ] {
            assert_eq!(raised(run(&change)), PLACE, "{why}");
        }
        assert_eq!(raised(store.lock_for_tests().execute(&other, [])), PLACE);
        // A zone of another command does not move onto a command with a row.
        assert_eq!(
            raised(run(
                "UPDATE command_zones SET command = ?1 WHERE command = 'other'"
            )),
            ZONE
        );
        assert_eq!(
            run("DELETE FROM record_changes WHERE command = ?1").unwrap(),
            1
        );
    }

    /// Every method of the store that moves a state refuses to move a pending command.
    fn nothing_moves_a_pending_command(store: &ControlStore, id: &CommandId) {
        assert!(
            store
                .set_state(id, CommandState::Activated, None, UnixSeconds::new(200))
                .is_err()
        );
        assert!(store.stage(id, b"generation").is_err());
        assert!(
            store
                .fail_unwritten(id, "x", UnixSeconds::new(200))
                .is_err()
        );
        assert!(
            store
                .finish_in_journals(
                    id,
                    CommandState::Activated,
                    None,
                    UnixSeconds::new(200),
                    &[]
                )
                .is_err()
        );
        assert_eq!(state_of(store, id.as_str()), "received");
    }

    /// The triggers stand after the last migration, also on a ledger that the migration brought
    /// forward. A later migration that rebuilds `commands`, `command_zones` or `record_changes`
    /// drops the triggers of the table, and fails this until it makes them again.
    #[test]
    fn the_triggers_stand_after_the_last_migration() {
        let names = |connection: &Connection| -> Vec<String> {
            let mut statement = connection
                .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let expected = [
            "acme_removal_settles",
            "command_values_of_a_failure",
            "ledger_stamp_goes_with_a_state",
            "ledger_stamp_starts_null",
            "record_audit_on_delete",
            "record_audit_on_insert",
            "record_audit_starts_once",
            "record_audit_stays",
            "record_change_era_moves_up",
            "record_change_era_starts_once",
            "record_change_era_stays",
            "record_change_keeps_its_era",
            "record_change_pending_stays",
            "record_change_place_on_delete",
            "record_change_place_on_insert",
            "record_change_place_on_update",
            "record_change_settles_once",
            "record_change_starts_in_its_era",
            "record_change_starts_unsettled",
            "record_change_state_follows_result",
            "record_change_zone_stays_on_delete",
            "record_change_zone_stays_on_insert",
            "record_change_zone_stays_on_update",
            "record_command_is_a_record_change",
            "record_command_keeps_its_id",
        ];
        let fresh = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(fresh.path()).unwrap();
        assert_eq!(names(&store.lock_for_tests()), expected);

        let older = tempfile::tempdir().unwrap();
        let path = older.path().join(FILE);
        drop(open(&path, Durability::Flush, &MIGRATIONS[..8]).unwrap());
        let store = crate::state_file::testing::control(older.path()).unwrap();
        assert_eq!(names(&store.lock_for_tests()), expected);
    }
}
