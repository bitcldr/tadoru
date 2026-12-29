//! The copy of a part, run on a source that a fuzz target or a seed writes: a damaged or crafted
//! database of a part and the text of its schema.
//!
//! It compiles under `cfg(test)` and under `cfg(fuzzing)`, which cargo-fuzz sets, so the replay of
//! the seeds and of the regressions runs the same checks as the target. A build that ships has
//! neither.
//!
//! What it holds the copy to, for every input:
//!
//! - It never panics.
//! - It never runs a text of the source. The harness watches the connection of the copy with an
//!   authorizer: a statement that names the marker function `MARKER` was made from text of the
//!   source, because no text of the part, nor of the copy, names it. `$` in the schema text of an
//!   input stands for a call of the marker, which sets a flag when it runs.
//! - It refuses the source, and then no table of the part stays in the new file, or it copies rows
//!   that equal the rows of the source, with their rowids.
//!
//! The input is one byte that picks the part, the shape of the source and the way it is made, and
//! the rest of it. Its bit `0x20` picks the part `query_log`, whose copy runs the check of its
//! rows, as each copy of that part does. In the way "file" the rest is the file of the source. In the ways "replace" and
//! "add" the source is a valid database of the part with a few rows, and the rest is one byte that
//! picks an object, then the schema text that takes the place of the text of that object, or that
//! makes a view or a trigger of its own.

// The harness panics on purpose: a check that fails is the finding of a fuzz run.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::functions::FunctionFlags;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use sqlite_base::part::{self, Part};

use super::{Copied, CopyError, PartCopy, Source, attach, copy};

/// The function that no text of the part names, which the harness makes on the connection of the
/// copy before the attach, so a text of the source can name it. It is deterministic and innocuous,
/// so a generated column, a check and a view may call it with `trusted_schema` off. A call sets a
/// flag, so a run of the text shows, and the authorizer sees a statement that names it at prepare.
const MARKER: &str = "tripwire";
/// What `$` stands for in the schema text of an input.
const CALL: &str = "tripwire()";

/// What a run did, for a test to see that its seed reaches what it was made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The input made no source, or SQLite refused the file at the attach.
    NoSource,
    /// The copy refused the source.
    Refused,
    /// The copy took the source, and every row is in the new file.
    Copied(Copied),
}

const PARTS: [Part; 4] = [Part::Auth, Part::Control, Part::Serials, Part::RecordTimes];

/// The parts of a whole state file.
const WHOLE: [Part; 5] = [
    Part::Auth,
    Part::Control,
    Part::Serials,
    Part::RecordTimes,
    Part::QueryLog,
];

fn steps(part: Part) -> &'static [sqlite_base::open::Migration] {
    match part {
        Part::Auth => crate::auth::MIGRATIONS,
        Part::Control => crate::control::MIGRATIONS,
        Part::Serials => crate::witness::MIGRATIONS,
        Part::RecordTimes => crate::record_times::MIGRATIONS,
        Part::QueryLog => ::query_log::part::MIGRATIONS,
    }
}

/// The input that makes a valid source with `text` in place of the text of the object `object`
/// of `part`, or as a view of its own where `replace` is false.
#[must_use]
pub fn crafted(part: Part, shape: Source, replace: bool, object: u8, text: &str) -> Vec<u8> {
    let mut input = vec![head(part, shape, if replace { 1 } else { 2 }), object];
    input.extend_from_slice(text.as_bytes());
    input
}

/// The input that makes the file `bytes` the source.
#[must_use]
pub fn file(part: Part, shape: Source, bytes: &[u8]) -> Vec<u8> {
    let mut input = vec![head(part, shape, 0)];
    input.extend_from_slice(bytes);
    input
}

fn head(part: Part, shape: Source, way: u8) -> u8 {
    let at = PARTS.iter().position(|&own| own == part).unwrap_or(0);
    let at = u8::try_from(at).unwrap_or(0);
    let log = match part {
        Part::QueryLog => 0x20,
        _ => 0,
    };
    at | (u8::from(shape == Source::Whole) << 2) | (way << 3) | log
}

/// The file of a valid database of `part` at `path`: made once for each part and shape, and copied
/// after, because a run of the target is much cheaper that way.
fn valid(path: &Path, part: Part, shape: Source) -> Option<()> {
    static MADE: Mutex<BTreeMap<(Part, bool), Vec<u8>>> = Mutex::new(BTreeMap::new());
    let key = (part, shape == Source::Whole);
    let mut made = MADE.lock().ok()?;
    if let Entry::Vacant(slot) = made.entry(key) {
        let dir = tempfile::tempdir().ok()?;
        let file = dir.path().join("valid.sqlite");
        make_valid(&file, part, shape)?;
        slot.insert(std::fs::read(&file).ok()?);
    }
    std::fs::write(path, made.get(&key)?).ok()
}

/// A valid database of `part` at its newest step, alone or with the other parts beside it, with a
/// row in each table that takes one.
fn make_valid(path: &Path, part: Part, shape: Source) -> Option<()> {
    let connection = part::make(path).ok()?;
    let parts: &[Part] = match shape {
        Source::Alone => &[part],
        Source::Whole => &WHOLE,
    };
    for &each in parts {
        part::migrate_part(&connection, path, each, steps(each)).ok()?;
    }
    for table in part.tables() {
        rows_for(&connection, table);
    }
    Some(())
}

/// The length that the text of a table gives a blob column, as `length(column) = N`, or 32.
fn blob_length(text: &str, column: &str) -> u32 {
    let wanted = format!("length({column}) = ");
    text.find(&wanted)
        .map(|at| &text[at + wanted.len()..])
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .unwrap_or(32)
}

/// A row in `table`, from the types that it declares. A table whose rules refuse it stays empty.
fn rows_for(connection: &Connection, table: &str) {
    // The words, the pairs of columns and the references of these tables refuse a row of any values.
    // The last table of them brings the rows of all.
    if table == "served_signed" {
        fill_signing(connection);
        return;
    }
    // The check of a verifier refuses a text of any other form.
    if table == "recovery_codes" {
        connection
            .execute_batch(
                "INSERT INTO recovery_codes SELECT id, printf('%064d', 1), 1 FROM accounts",
            )
            .expect("a recovery code");
        return;
    }
    let Ok(mut info) = connection.prepare(&format!("PRAGMA table_info(\"{table}\")")) else {
        return;
    };
    let columns: Vec<(String, String)> = info
        .query_map([], |row| Ok((row.get(1)?, row.get(2)?)))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default();
    let text: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = ?1",
            [table],
            |row| row.get(0),
        )
        .unwrap_or_default();
    let names: Vec<String> = columns
        .iter()
        .map(|(name, _)| format!("\"{name}\""))
        .collect();
    let values: Vec<String> = columns
        .iter()
        .map(|(name, kind)| match kind.to_ascii_uppercase().as_str() {
            "BLOB" => format!("zeroblob({})", blob_length(&text, name)),
            kind if kind.contains("INT") => String::from("1"),
            // The check of this column refuses another word.
            _ if name == "source" && text.contains("('oidc', 'ldap')") => String::from("'oidc'"),
            _ => String::from("'x'"),
        })
        .collect();
    let _ = connection.execute_batch(&format!(
        "INSERT INTO \"{table}\" ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    ));
}

/// Put `text` in the schema of the file at `path`, written as SQLite's own tool does.
fn written(path: &Path, part: Part, replace: bool, object: u8, text: &str) -> Option<()> {
    let writer = Connection::open(path).ok()?;
    writer.execute_batch("PRAGMA writable_schema = ON").ok()?;
    let mut listing = writer
        .prepare("SELECT rowid, tbl_name FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid")
        .ok()?;
    let held: Vec<(i64, String)> = listing
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .ok()?
        .flatten()
        .filter(|(_, table)| part.holds(table))
        .collect();
    let (rowid, table) = held.get(usize::from(object) % held.len().max(1))?;
    if replace {
        writer
            .execute(
                "UPDATE sqlite_master SET sql = ?2 WHERE rowid = ?1",
                rusqlite::params![rowid, text],
            )
            .ok()?;
    } else {
        // A view is its own table in `sqlite_master`, and a trigger names the table it is on.
        let (kind, on) = match object & 0x80 {
            0 => ("view", "crafted"),
            _ => ("trigger", table.as_str()),
        };
        writer
            .execute(
                "INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
                 VALUES (?1, 'crafted', ?2, 0, ?3)",
                rusqlite::params![kind, on, text],
            )
            .ok()?;
    }
    Some(())
}

/// The tables of `part` in the schema `schema`, sorted.
fn tables(connection: &Connection, schema: &str, part: Part) -> Vec<String> {
    let Ok(mut statement) = connection.prepare(&format!(
        "SELECT name FROM {schema}.sqlite_master WHERE type = 'table' ORDER BY name"
    )) else {
        return Vec::new();
    };
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .map(|rows| rows.flatten().filter(|name| part.holds(name)).collect())
        .unwrap_or_default()
}

/// Every row of `table`, with its rowid, as text, sorted. Each cell is read as it stands, so a text
/// that is not UTF-8 reads too, as its bytes. `None` only where the table does not read at all.
fn rows(connection: &Connection, schema: &str, table: &str) -> Option<Vec<String>> {
    let mut statement = connection
        .prepare(&format!("SELECT rowid, * FROM {schema}.\"{table}\""))
        .or_else(|_| connection.prepare(&format!("SELECT * FROM {schema}.\"{table}\"")))
        .ok()?;
    let width = statement.column_count();
    let mut found: Vec<String> = statement
        .query_map([], |row| {
            (0..width)
                .map(|at| {
                    row.get_ref(at).map(|cell| match cell {
                        ValueRef::Null => String::from("null"),
                        ValueRef::Integer(number) => format!("i{number}"),
                        ValueRef::Real(number) => format!("r{:x}", number.to_bits()),
                        ValueRef::Text(bytes) => format!("t{bytes:?}"),
                        ValueRef::Blob(bytes) => format!("b{bytes:?}"),
                    })
                })
                .collect::<rusqlite::Result<Vec<_>>>()
                .map(|row| row.join(","))
        })
        .ok()?
        .collect::<rusqlite::Result<_>>()
        .ok()?;
    found.sort();
    Some(found)
}

/// The version of `part` in `schema_parts` of `schema`, if it has a row.
fn versioned(connection: &Connection, schema: &str, part: Part) -> Option<i64> {
    connection
        .query_row(
            &format!("SELECT version FROM {schema}.schema_parts WHERE part = ?1"),
            [part.name()],
            |row| row.get(0),
        )
        .ok()
}

/// The objects of `part` in `sqlite_master` of `schema`: a table of it, or an object on one.
fn objects(connection: &Connection, schema: &str, part: Part) -> Vec<String> {
    let Ok(mut statement) = connection.prepare(&format!(
        "SELECT name, tbl_name FROM {schema}.sqlite_master"
    )) else {
        return Vec::new();
    };
    statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map(|rows| {
            rows.flatten()
                .filter(|(name, table)| part.holds(name) || part.holds(table))
                .map(|(name, _)| name)
                .collect()
        })
        .unwrap_or_default()
}

/// Copy the source that `data` makes, and hold the copy to what the module says.
///
/// # Panics
///
/// Where the copy breaks one of the rules above, which is the finding of a fuzz run.
#[must_use]
pub fn copy_for_fuzzing(data: &[u8]) -> Outcome {
    let Some((&first, rest)) = data.split_first() else {
        return Outcome::NoSource;
    };
    let part = match first & 0x20 {
        0 => PARTS[usize::from(first & 3)],
        _ => Part::QueryLog,
    };
    let shape = if first & 4 == 0 {
        Source::Alone
    } else {
        Source::Whole
    };
    let way = (first >> 3) & 3;
    // Memory-backed where there is such a directory: a run makes two files and syncs each, and a
    // fuzz run makes many.
    let Ok(dir) = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir()) else {
        return Outcome::NoSource;
    };
    let source = dir.path().join("source.sqlite");
    let made = match (way, rest.split_first()) {
        (1 | 2, Some((&object, text))) => {
            let text = String::from_utf8_lossy(text).replace('$', CALL);
            valid(&source, part, shape)
                .and_then(|()| written(&source, part, way == 1, object, &text))
        }
        (1 | 2, None) => None,
        _ => std::fs::write(&source, rest).ok(),
    };
    if made.is_none() {
        return Outcome::NoSource;
    }
    let Ok(mut connection) = part::make(&dir.path().join("new.sqlite")) else {
        return Outcome::NoSource;
    };
    let ran = Arc::new(AtomicBool::new(false));
    let called = Arc::clone(&ran);
    let registered = connection.create_scalar_function(
        MARKER,
        0,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        move |_| {
            called.store(true, Ordering::SeqCst);
            Ok(rusqlite::types::Null)
        },
    );
    if registered.is_err() {
        return Outcome::NoSource;
    }
    if let Err(error) = attach(&connection, &source, "source") {
        // A file that SQLite will not attach is damage, whatever the cause it gives.
        assert!(
            matches!(error, sqlite_base::StoreError::NotADatabase { .. }),
            "the attach of a damaged source gave {error}"
        );
        return Outcome::NoSource;
    }
    let plan = PartCopy {
        part,
        steps: steps(part),
        from: "source",
        into: "main",
        source: shape,
    };
    let seen = Arc::clone(&ran);
    let watching = connection.authorizer(Some(move |context: AuthContext<'_>| {
        if let AuthAction::Function { function_name } = context.action
            && function_name.eq_ignore_ascii_case(MARKER)
        {
            seen.store(true, Ordering::SeqCst);
        }
        Authorization::Allow
    }));
    if watching.is_err() {
        return Outcome::NoSource;
    }
    let found = copy(&connection, &plan, || match part {
        Part::QueryLog => crate::state_file::query_log::checked(&connection, "main"),
        _ => Ok(()),
    });
    connection
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .expect("the harness takes its authorizer off");
    assert!(
        !ran.load(Ordering::SeqCst),
        "the copy ran a text of the source"
    );
    match found {
        Ok(copied) => {
            let apart = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .expect("the source that the copy read opens again");
            let tables_of = tables(&apart, "main", part);
            assert_eq!(tables(&connection, "main", part), tables_of, "the tables");
            for table in tables_of {
                let (new, old) = (
                    rows(&connection, "main", &table),
                    rows(&apart, "main", &table),
                );
                assert!(new.is_some() && old.is_some(), "the rows of {table} read");
                assert_eq!(new, old, "the rows of {table}");
            }
            let wanted = versioned(&apart, "main", part).filter(|&version| version > 0);
            assert_eq!(
                versioned(&connection, "main", part),
                wanted,
                "the version of the part"
            );
            assert_eq!(wanted.unwrap_or(0), i64::from(copied.version));
            // The reader of a copy after the copy: it takes or refuses any rows, and never panics.
            if part == Part::Serials {
                let _ = crate::state_file::witness_rows_read(&connection);
            }
            Outcome::Copied(copied)
        }
        Err(error) => {
            assert!(
                !matches!(error, CopyError::Failed { .. }),
                "a source that SQLite attached never fails the copy: {error}"
            );
            assert_eq!(
                objects(&connection, "main", part),
                Vec::<String>::new(),
                "a refused copy left objects: {error}"
            );
            assert_eq!(
                versioned(&connection, "main", part),
                None,
                "a refused copy left its version: {error}"
            );
            Outcome::Refused
        }
    }
}

/// A row in each table of the signing of the part `serials`, with a value in every column that can
/// hold one: an open decision with a signed target and one that ends signing, a decision that
/// ended, one that a restore ended with a key file that stays and an apex with no zone, a hold, two
/// waits and an apex that is served signed. These are the columns of version 11.
pub(crate) const ROWS_OF_11: &str = "
    UPDATE store SET last_restore = x'0102030405060708090a0b0c0d0e0f10', signing_lost = 41;
    INSERT INTO served_signed (apex, name, since, key)
        VALUES (x'046c65667400', 'left.', 42, zeroblob(32));
    INSERT INTO signing_holds (apex, name, word, restore_id, since)
        VALUES (x'046c65667400', 'left.', 'archive', x'0102030405060708090a0b0c0d0e0f10', 43);
    INSERT INTO signing_waits (apex, name, kind, restore_id, key_identity, serial, needed_ms,
                               proved_ms, boot_id, boot_ms)
        VALUES (x'046c65667400', 'left.', 'ds', x'0102030405060708090a0b0c0d0e0f10',
                zeroblob(32), 4294967295, 9, 8, zeroblob(16), 7),
               (x'046c65667400', 'left.', 'signature', NULL, NULL, NULL, 9, 8, zeroblob(16), 7);
    UPDATE served_signed SET ds_ready = zeroblob(32), ds_ready_at = 43, brought = 4294967295,
        brought_at = 44, zsk = zeroblob(32), zsk_since = 45;
    INSERT INTO signing_parent (apex, name, largest_ds_ttl, lost_restore_id, lost_proved_ms,
                                lost_boot_id, lost_boot_ms)
        VALUES (x'046c65667400', 'left.', 3600, NULL, 1, zeroblob(16), 2),
               (x'067369676e656400', 'signed.', NULL, NULL, NULL, NULL, NULL);
    INSERT INTO signing_servers (apex, address, port, restore_id, proved_ms, boot_id, boot_ms)
        VALUES (x'046c65667400', x'c0000201', 53, NULL, 1, zeroblob(16), 2),
               (x'046c65667400', zeroblob(16), 65535, NULL, 1, zeroblob(16), 2);
    INSERT INTO signing_decisions (command, kind, restore_id, revision, revision_before, decided_at,
                                   result, problem, ended_at)
        VALUES ('full-open', 'generation', x'0102030405060708090a0b0c0d0e0f10', 9, 8, 44,
                NULL, NULL, NULL),
               ('full-ended', 'keys', NULL, NULL, NULL, 45, 'failed', 'the words', 46),
               ('full-void', 'leave', NULL, NULL, NULL, 45, 'void', 'a restore ended it', 46);
    UPDATE signing_decisions SET made = 1 WHERE command = 'full-void';
    INSERT INTO signing_targets (command, apex, name, zone_id, base_serial, base_digest,
            base_version, row, serial, digest, digest_version, max_expire, fact, ends_hold,
            hold_restore, source, key_before, key_after, journal, first_sequence, frames,
            frame_checksum, evidence, evidence_at, audit, retired_name, cleanup, state, problem)
        VALUES ('full-open', x'067369676e656400', 'signed.', 'signed', 3, zeroblob(32), 1,
                'signed', 4, zeroblob(32), 1, 3600, 'set', 0, NULL, zeroblob(32), zeroblob(32),
                zeroblob(32), zeroblob(16), 5, zeroblob(9000), NULL, NULL, NULL, NULL, NULL,
                'none', 'owed', NULL),
               ('full-open', x'046c65667400', 'left.', 'left', NULL, NULL, NULL, 'stays', NULL,
                NULL, NULL, NULL, 'end', 1, x'0102030405060708090a0b0c0d0e0f10', NULL,
                zeroblob(32), NULL, zeroblob(16), 6, NULL, zeroblob(32), 'the parent has no DS',
                47, NULL, 'keys.retired-3.toml', 'left', 'owed', NULL),
               ('full-ended', x'056f7468657200', 'other.', 'other', 3, NULL, 0, 'stays', NULL,
                NULL, NULL, NULL, 'keep', 0, NULL, zeroblob(32), NULL, zeroblob(32), NULL, NULL,
                NULL, NULL, NULL, NULL, zeroblob(16), NULL, 'none', 'failed', 'the words'),
               ('full-void', x'04676f6e6500', 'gone.', NULL, NULL, NULL, NULL, 'stays', NULL, NULL,
                NULL, NULL, 'end', 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                NULL, NULL, 'none', 'done', NULL);
    INSERT INTO signing_targets (command, apex, name, zone_id, row, fact, ends_hold, source,
            key_before, journal, end_sequence, end_checksum, evidence, evidence_at, audit, cleanup,
            state, key_note)
        VALUES ('full-void', x'046b65707400', 'kept.', 'kept', 'stays', 'end', 0, zeroblob(32),
                zeroblob(32), zeroblob(16), 7, zeroblob(32), 'the parent has no DS', 47,
                zeroblob(16), 'stays', 'done', 'it is a key of other.');
";

/// [`ROWS_OF_11`] with what version 12 added: a goal with a fact of each kind, a DS set with no known TTL,
/// a rollover that this node started, and a change of keys that ends one.
const ROWS_OF_12: &str = "
    UPDATE store SET rollover_goal = 13;
    INSERT INTO signing_rollovers (apex, name, choice, goal, since)
        VALUES (x'046c65667400', 'left.', 'cancel', 11, 48);
    INSERT INTO signing_facts (apex, fact, address, port, key_identity, serial, goal, number,
                               stated_at)
        VALUES (x'046c65667400', 'server', x'c0000201', 53, zeroblob(32), 4294967295, 11, 12, 49),
               (x'046c65667400', 'parent', x'', 0, zeroblob(32), 3, 0, 13, 50);
    UPDATE signing_parent SET ttl_unknown = 1;
    UPDATE served_signed SET started = zeroblob(32);
    INSERT INTO signing_decisions (command, kind, restore_id, decided_at)
        VALUES ('full-step', 'keys', x'0102030405060708090a0b0c0d0e0f10', 51);
    INSERT INTO signing_targets (command, apex, name, zone_id, base_serial, base_digest, base_version,
            row, serial, digest, digest_version, max_expire, fact, ends_hold, source, key_before,
            key_after, journal, first_sequence, frames, cleanup, state, rollover, ready_key)
        VALUES ('full-step', x'047374657000', 'step.', 'step', 3, zeroblob(32), 1, 'signed', 4,
                zeroblob(32), 1, 3600, 'set', 0, zeroblob(32), zeroblob(32),
                CAST('01234567890123456789012345678901' AS BLOB), zeroblob(16), 5, zeroblob(9), 'none', 'owed', 'end', zeroblob(32));
";

/// What version 13 added: a statement about the parent that also covers its name servers.
const ROWS_OF_13: &str = "UPDATE signing_facts SET names_servers = 1 WHERE fact = 'parent'";

/// What version 14 added: a stated list of servers, and one that a look made void.
const ROWS_OF_14: &str = "
    INSERT INTO signing_lists (apex, servers, number, stated_at, void)
        VALUES (x'046c65667400', '192.0.2.1:53 [2001:db8::1]:5353', 11, 52, 0),
               (x'067369676e656400', '192.0.2.2:53', 12, 53, 1);
";

/// Write a row in each table of the signing, with a value in every column that can hold one.
pub(crate) fn fill_signing(connection: &Connection) {
    for rows in [ROWS_OF_11, ROWS_OF_12, ROWS_OF_13, ROWS_OF_14] {
        connection
            .execute_batch(rows)
            .expect("the rows of the signing hold every rule of their tables");
    }
}
