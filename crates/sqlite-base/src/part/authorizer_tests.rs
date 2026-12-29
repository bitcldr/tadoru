//! The authorizer of each part, on a file that holds the tables of every part: the cases by
//! statement, and a property over random statements and pragmas.
//!
//! The lists of the tables here are written out by hand, not read from `Part::tables`, so a table
//! that the list of the crate misses or adds fails a test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod cases;
mod property;

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use super::{FILE, Part};

/// The tables of each part, written out by hand.
const TABLES: [(Part, &[&str]); 5] = [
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

/// Break: leave a table of a part out of the list above, so no test of the authorizer tries it.
#[test]
fn the_list_holds_the_tables_of_each_part() {
    for part in Part::ALL {
        let sorted = |tables: &[&'static str]| {
            let mut tables = tables.to_vec();
            tables.sort_unstable();
            tables
        };
        assert_eq!(sorted(tables(part)), sorted(part.tables()), "{part:?}");
    }
}

/// The tables of `part`, as the list above writes them.
fn tables(part: Part) -> &'static [&'static str] {
    TABLES
        .iter()
        .find(|(listed, _)| *listed == part)
        .map(|(_, tables)| *tables)
        .unwrap_or(&[])
}

/// The first table of a part other than `part`.
fn other(part: Part) -> (Part, &'static str) {
    TABLES
        .iter()
        .find(|(listed, _)| *listed != part)
        .map(|(listed, tables)| (*listed, tables[0]))
        .unwrap_or((part, ""))
}

/// A file in write-ahead logging with every table of every part, and `schema_parts`. The first
/// table of each part has an index and a trigger that writes the second, each other table names
/// the first, and `journals` takes its keys by `AUTOINCREMENT`, as in the ledger.
fn root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let mut schema = String::from(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE schema_parts (part TEXT PRIMARY KEY, version INTEGER) STRICT;\n",
    );
    for (_, tables) in TABLES {
        let first = tables[0];
        schema.push_str(&format!(
            "CREATE TABLE {first} (id INTEGER PRIMARY KEY, value TEXT);
             CREATE INDEX {first}_by_value ON {first} (value);\n"
        ));
        for table in &tables[1..] {
            let key = match *table {
                "journals" => "id INTEGER PRIMARY KEY AUTOINCREMENT",
                _ => "id INTEGER PRIMARY KEY",
            };
            schema.push_str(&format!(
                "CREATE TABLE {table} ({key}, value TEXT, owner INTEGER REFERENCES {first} (id));\n"
            ));
        }
        if let Some(second) = tables.get(1) {
            schema.push_str(&format!(
                "CREATE TRIGGER {first}_noted AFTER INSERT ON {first}
                 BEGIN INSERT INTO {second} (value) VALUES (NEW.value); END;\n"
            ));
        }
    }
    Connection::open(&path)
        .unwrap()
        .execute_batch(&schema)
        .unwrap();
    (dir, path)
}

/// A connection of `part` to the file of `root`, with the limit of the log of a part and the
/// authorizer of the part.
fn open(root: &Path, part: Part) -> Connection {
    let mut connection = Connection::open(root.join(FILE)).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA journal_size_limit = {}",
            super::JOURNAL_SIZE_LIMIT
        ))
        .unwrap();
    part.guard(&mut connection).unwrap();
    connection
}

/// A connection with no authorizer, to read and write the file as an administrator.
fn administrator(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

/// Whether `error` is the refusal of the authorizer.
fn denied(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
}
