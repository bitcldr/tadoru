//! The stored result of each change of records through the API (ADR-095, Decision 6).
//!
//! One row for each key of a caller: the command it names, what the request was, its result and
//! the answer that the route sent. A repeat of the key gets that answer again. The meaning of the
//! outcomes, the rules and the body belongs to `config` and `api`. This store holds them, and
//! holds each column to the result that needs it.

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
/// again" and record no row (ADR-095 Decision 9).
///
/// The bounds are those of ADR-095, each counted in octets:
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use rusqlite::Connection;

    use super::super::{Durability, FILE, MIGRATIONS, hex, open};

    const RESULTS: [&str; 7] = [
        "pending",
        "applied",
        "unchanged",
        "not_held",
        "refused",
        "failed",
        "unknown",
    ];

    /// The columns that a result can leave empty, each with a value that its `CHECK` takes.
    const OPTIONAL: [(&str, &str); 12] = [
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

    /// Whether a row of `result` with the columns of `has` is one that the table keeps, by the
    /// table of Decision 6 of ADR-095, written out apart from the `CHECK`s.
    fn allowed(result: &str, has: impl Fn(&str) -> bool) -> bool {
        let wrote = matches!(result, "pending" | "applied" | "failed" | "unknown");
        let counted = matches!(result, "pending" | "applied" | "unchanged");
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
            && has("outcomes") == counted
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

    fn key(octet: u8) -> [u8; 16] {
        [octet; 16]
    }

    fn command_of(key: [u8; 16]) -> String {
        format!("records:{}:{}", hex(&key), "ab".repeat(16))
    }

    /// The SQL of a row of `record_changes` under the key of `octet`, with `columns` beside the
    /// columns that every row holds. A column of `columns` that is there already, one that every
    /// row holds or one named before, takes the value given last.
    fn row_sql(octet: u8, result: &str, columns: &[(&str, String)]) -> String {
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
    fn holds(mask: u32, name: &str) -> bool {
        OPTIONAL
            .iter()
            .position(|(column, _)| *column == name)
            .is_some_and(|index| mask & (1 << index) != 0)
    }

    /// The columns of the set `mask`, with the status of `result`.
    fn columns_of(result: &str, mask: u32) -> Vec<(&'static str, String)> {
        OPTIONAL
            .iter()
            .filter(|(name, _)| holds(mask, name))
            .map(|(name, value)| (*name, value.replace("STATUS", status_of(result))))
            .collect()
    }

    /// The columns of the smallest row of `result` that [`allowed`] takes: each that its result
    /// needs, and no other.
    fn whole(result: &str) -> Vec<(&'static str, String)> {
        let smallest = (0u32..(1 << OPTIONAL.len()))
            .filter(|mask| allowed(result, |name| holds(*mask, name)))
            .min_by_key(|mask| mask.count_ones())
            .unwrap();
        columns_of(result, smallest)
    }

    /// [`whole`], and for a refusal the list, the index and the excerpt of its line, which come
    /// together.
    fn with_line(result: &str) -> Vec<(&'static str, String)> {
        let mut columns = whole(result);
        if result == "refused" {
            columns.extend([
                ("list", "'add'".to_string()),
                ("line", "1".to_string()),
                ("excerpt", "'a line'".to_string()),
            ]);
        }
        columns
    }

    /// The ledger as the last migration leaves it, with the foreign keys off, so a row reaches the
    /// `CHECK`s alone. It writes in one transaction that
    /// it never commits, and syncs nothing, because a test writes many rows.
    fn checks_alone() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let connection = open(&dir.path().join(FILE), Durability::Flush, MIGRATIONS).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 PRAGMA synchronous = OFF;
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

    /// Every result with every set of the columns that a result can leave empty: the table keeps
    /// the row where the table of the decision says so, and refuses it otherwise.
    #[test]
    fn each_column_is_there_where_its_result_needs_it() {
        let (_dir, connection) = checks_alone();
        let mut kept = [0usize; RESULTS.len()];
        for (index, result) in RESULTS.into_iter().enumerate() {
            for mask in 0u32..(1 << OPTIONAL.len()) {
                let has = |name: &str| holds(mask, name);
                let columns = columns_of(result, mask);
                let inserted = try_insert(&connection, &row_sql(1, result, &columns));
                assert_eq!(
                    inserted.is_ok(),
                    allowed(result, has),
                    "{result} with {columns:?}: {inserted:?}"
                );
                kept[index] += usize::from(inserted.is_ok());
            }
        }
        // Each result keeps at least its whole row, so the test cannot pass by refusing all.
        assert!(kept.iter().all(|count| *count > 0), "{kept:?}");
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
        refused | list | 'other' | list IN
        refused | line | 0 | kept
        refused | line | 999 | kept
        refused | line | -1 | line BETWEEN 0 AND 999
        refused | line | 1000 | line BETWEEN 0 AND 999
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
            let mut columns = with_line(result);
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
}
