//! A state file with every part, for the tests of the open of a part and of its authorizer.
//!
//! The lists of the tables here are written out by hand, not read from `Part::tables`, so
//! a table that the list of the crate misses or adds fails a test.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Busy, Part};

/// The tables of each part, written out by hand.
pub const TABLES: [(Part, &[&str]); 5] = [
    (
        Part::Auth,
        &[
            "accounts",
            "tokens",
            "sessions",
            "account_changes",
            "account_groups",
            "group_members",
            "section_rights",
            "zone_rights",
            "session_acts",
            "second_factors",
            "recovery_codes",
            "sign_in_state",
            "outside_identities",
            "group_map",
            "outside_members",
        ],
    ),
    (
        Part::Control,
        &[
            "commands",
            "command_zones",
            "journals",
            "journal_places",
            "journal_links",
            "journal_highest",
            "journal_first_revision",
            "acme_records",
            "record_changes",
            "record_change_era",
            "record_audit",
            "witness_commands",
            "witness_command_rows",
            "witness_commands_next",
            "witness_since",
            "freeze_statements",
            "signing_cleared",
            "signing_overrides",
            "acts",
            "command_values",
            "audit_clock",
        ],
    ),
    (
        Part::Serials,
        &[
            "store",
            "witness",
            "applied",
            "quarantine",
            "uncovered",
            "rekey_pending",
            "signing_targets",
            "signing_decisions",
            "signing_waits",
            "signing_servers",
            "signing_parent",
            "signing_rollovers",
            "signing_facts",
            "signing_lists",
            "signing_holds",
            "served_signed",
        ],
    ),
    (Part::RecordTimes, &["points", "times"]),
    (
        Part::QueryLog,
        &["query_log_store", "query_log_ids", "query_log_redactions"],
    ),
];

/// The tables of `part`, as the list above writes them.
pub fn tables(part: Part) -> &'static [&'static str] {
    TABLES
        .iter()
        .find(|(listed, _)| *listed == part)
        .map(|(_, tables)| *tables)
        .unwrap_or(&[])
}

/// The first table of a part other than `part`.
pub fn other(part: Part) -> (Part, &'static str) {
    TABLES
        .iter()
        .find(|(listed, _)| *listed != part)
        .map(|(listed, tables)| (*listed, tables[0]))
        .unwrap_or((part, ""))
}

/// The steps of a part for the tests: its first table, with an index and a trigger, at version 1,
/// and its other tables at version 2. Each table holds a key and a value. The first table of the
/// part `control` is `commands`, and `journals` takes its keys by `AUTOINCREMENT`, as in the
/// ledger. The step 2 of `control` uses a temporary table and `ignore_check_constraints`, as the
/// step 23 of the ledger does, which no authorizer could let through.
pub fn steps(part: Part) -> Vec<Migration> {
    let tables = tables(part);
    let first = tables[0];
    let one = format!(
        "CREATE TABLE {first} (id INTEGER PRIMARY KEY, value TEXT);
         CREATE INDEX {first}_by_value ON {first} (value);
         CREATE TABLE {first}_kept (id INTEGER PRIMARY KEY);
         DROP TABLE {first}_kept;"
    );
    let mut two = String::new();
    for table in &tables[1..] {
        let key = match *table {
            "journals" => "id INTEGER PRIMARY KEY AUTOINCREMENT",
            _ => "id INTEGER PRIMARY KEY",
        };
        two.push_str(&format!(
            "CREATE TABLE {table} ({key}, value TEXT, owner INTEGER REFERENCES {first} (id));\n"
        ));
    }
    if let Some(second) = tables.get(1) {
        two.push_str(&format!(
            "CREATE TRIGGER {first}_noted AFTER INSERT ON {first}
             BEGIN INSERT INTO {second} (value) VALUES (NEW.value); END;\n"
        ));
    }
    if part == Part::Control {
        two.push_str(
            "CREATE TEMP TABLE control_check (found TEXT);
             PRAGMA ignore_check_constraints = ON;
             INSERT INTO control_check VALUES ('seen');
             PRAGMA ignore_check_constraints = OFF;
             DROP TABLE temp.control_check;\n",
        );
    }
    vec![
        Migration {
            version: 1,
            statements: leak(one),
        },
        Migration {
            version: 2,
            statements: leak(two),
        },
    ]
}

/// A text that lives for the test, as a step of a migration holds its statements.
pub fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// A new state root with a state file that holds `parts`, each at its newest step, and the path of
/// the file. The file is in rollback-journal mode, as a make leaves it.
pub fn root_with(parts: &[Part]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join(part::FILE);
    let connection = part::make(&path).expect("a new state file");
    for part in parts {
        part::migrate_part(&connection, &path, *part, &steps(*part)).expect("the steps of a part");
    }
    drop(connection);
    (dir, path)
}

/// A state root with every part.
pub fn root() -> (tempfile::TempDir, PathBuf) {
    root_with(&Part::ALL)
}

/// The connection of `part` of the state file of `root`, with no busy timeout.
pub fn open(root: &Path, part: Part) -> Connection {
    part::open_part(root, part, &steps(part), Busy::Handled).expect("the open of a part")
}

/// Whether `error` is the refusal of the authorizer.
pub fn denied(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
}

/// A connection with no authorizer, to read and write the file as an administrator.
pub fn administrator(path: &Path) -> Connection {
    Connection::open(path).expect("an open of the file")
}

/// Each file of `dir`, with its mode, its length and its bytes, in the order of the names.
pub fn snapshot(dir: &Path) -> Vec<(String, u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt as _;

    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("a listing")
        .map(|entry| {
            let entry = entry.expect("an entry");
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).expect("a stat");
            let bytes = match meta.is_file() {
                true => std::fs::read(&path).expect("the bytes"),
                false => Vec::new(),
            };
            (
                entry.file_name().to_string_lossy().into_owned(),
                meta.permissions().mode(),
                bytes,
            )
        })
        .collect();
    files.sort();
    files
}
