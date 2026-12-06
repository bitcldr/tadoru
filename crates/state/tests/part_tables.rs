//! The tables of each part, read from `sqlite_master` of the files that a start makes, held to the
//! list of the parts.
//!
//! Each owner type of a part makes its tables with the steps of its part. This test opens each
//! store in a new state root, reads what stands in its file, and holds it to `Part::tables`: a table
//! that no part lists fails it, a table that a part lists for the file and that the steps did not
//! make fails it, and so does an index or a trigger on a table of no part.
//!
//! A new part adds one row to `PARTS`, and takes its part out of `PENDING`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::{Part, SCHEMA_PARTS};
use tadoru_core::UnixSeconds;

/// The parts whose tables stand in a file that a start makes, each with its file. A part adds one
/// row here when its owner type makes it.
const PARTS: [(Part, &str); 4] = [
    (Part::Auth, "state.sqlite"),
    (Part::Control, "control.sqlite"),
    (Part::Serials, "serials.sqlite"),
    (Part::RecordTimes, "state.sqlite"),
];

/// The parts that no start makes in a file of this list yet: their tables are not those of
/// `Part::tables` in any file. A part leaves this list when it joins `PARTS`.
const PENDING: [Part; 1] = [Part::QueryLog];

/// Tables that stand in no file between two steps of a part: the steps make and rename them.
const WITHIN_A_STEP: [&str; 1] = ["witness_commands_next"];

/// The table of the version of a store file of its own. It belongs to no part: the one state file
/// keeps the versions in `schema_parts`. Each store file that is not the state file holds it, and
/// the test fails on one that does not, so the entry goes when the last store moves into the one
/// file.
const OF_A_STORE_FILE: [&str; 1] = ["schema_version"];

/// The state file, whose table of the versions of its parts, `schema_parts`, belongs to no part.
const STATE_FILE: &str = "state.sqlite";

/// The names of the tables, and the pairs of the name and the table of each index and trigger,
/// that stand in `connection`, without the tables of SQLite itself.
fn objects(connection: &Connection) -> (BTreeSet<String>, BTreeSet<(String, String)>) {
    let mut statement = connection
        .prepare(
            "SELECT type, name, tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
        )
        .unwrap();
    let rows: Vec<(String, String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut tables = BTreeSet::new();
    let mut others = BTreeSet::new();
    for (kind, name, table) in rows {
        if kind == "table" {
            tables.insert(name);
        } else {
            others.insert((name, table));
        }
    }
    (tables, others)
}

/// The faults of the file of `part`, read through `connection`, as lines of words. The tables of
/// the parts `beside`, the other parts of the same file, and their indexes and triggers, are no
/// fault of `part`.
fn faults(part: Part, beside: &[Part], connection: &Connection) -> Vec<String> {
    let (tables, others) = objects(connection);
    let mut bad = Vec::new();
    for table in tables
        .iter()
        .filter(|name| !OF_A_STORE_FILE.contains(&name.as_str()) && *name != SCHEMA_PARTS)
    {
        match Part::of_table(table) {
            None => bad.push(format!("the table `{table}` is listed by no part")),
            Some(owner) if owner != part && !beside.contains(&owner) => bad.push(format!(
                "the table `{table}` stands in the file of {} and belongs to {}",
                part.name(),
                owner.name()
            )),
            Some(_) => {}
        }
    }
    for name in WITHIN_A_STEP {
        if tables.contains(name) {
            bad.push(format!(
                "the table `{name}` stands after the steps, and its step makes and renames it"
            ));
        }
    }
    for name in part.tables() {
        if !tables.contains(*name) && !WITHIN_A_STEP.contains(name) {
            bad.push(format!(
                "the table `{name}` of {} is listed, and its steps did not make it",
                part.name()
            ));
        }
    }
    for (name, table) in &others {
        if !part.holds(table) && !beside.iter().any(|other| other.holds(table)) {
            bad.push(format!(
                "the index or trigger `{name}` is on `{table}`, a table that {} does not list",
                part.name()
            ));
        }
    }
    bad
}

fn connection(root: &Path, file: &str) -> Connection {
    Connection::open_with_flags(root.join(file), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap_or_else(|error| panic!("{file} did not open: {error}"))
}

/// Each name of `WITHIN_A_STEP` is a table of some part, so the list holds no other name.
#[test]
fn each_table_within_a_step_is_listed_by_a_part() {
    for name in WITHIN_A_STEP {
        assert!(
            Part::of_table(name).is_some(),
            "{name} is listed by no part"
        );
    }
}

/// Every part is in `PARTS` or in `PENDING`, once, so a new part cannot be left out.
#[test]
fn every_part_is_listed_once() {
    let mut seen: Vec<Part> = PARTS.iter().map(|(part, _)| *part).collect();
    seen.extend(PENDING);
    seen.sort();
    let mut all = Part::ALL.to_vec();
    all.sort();
    assert_eq!(seen, all, "PARTS and PENDING differ from Part::ALL");
}

/// The tables that each store makes are exactly the tables of its part.
#[test]
fn the_tables_of_each_file_are_the_tables_of_its_part() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    drop(state::Owner::take(path).unwrap());
    let control = state::ControlStore::open(path).unwrap();
    drop(
        state::witness::SerialWitness::open_at_start(path, &control, UnixSeconds::new(1)).unwrap(),
    );
    {
        let mut opened = state::state_file::open_at_start(path, &mut |_| {}).unwrap();
        drop(opened.record_times().unwrap());
        drop(opened.auth().unwrap());
    }
    drop(control);
    let mut bad = Vec::new();
    for (part, file) in PARTS {
        let connection = connection(path, file);
        assert!(
            !objects(&connection).0.is_empty(),
            "{file} holds no table, so the read is wrong"
        );
        // A table of another part of the same file is no fault of this part.
        let beside: Vec<Part> = PARTS
            .iter()
            .filter(|(other, with)| *with == file && *other != part)
            .map(|(other, _)| *other)
            .collect();
        bad.extend(faults(part, &beside, &connection));
        let versions: &[&str] = match file {
            STATE_FILE => &[SCHEMA_PARTS],
            _ => &OF_A_STORE_FILE,
        };
        for table in versions {
            assert!(
                objects(&connection).0.contains(*table),
                "{file} holds no `{table}`, the table of its versions"
            );
        }
    }
    assert!(bad.is_empty(), "the tables differ:\n{}", bad.join("\n"));
}

/// Each rule fails on a file that breaks it. Breaks: a table of no part; a table of another part;
/// a table that its steps did not make; an index and a trigger on a table of no part.
#[test]
fn a_file_that_breaks_a_rule_fails() {
    let make_for = |part: Part, setup: &str| {
        let connection = Connection::open_in_memory().unwrap();
        for table in part
            .tables()
            .iter()
            .filter(|name| !WITHIN_A_STEP.contains(name))
        {
            connection
                .execute_batch(&format!("CREATE TABLE {table} (a INTEGER)"))
                .unwrap();
        }
        connection.execute_batch(setup).unwrap();
        connection
    };
    let make = |setup: &str| make_for(Part::RecordTimes, setup);
    assert!(faults(Part::RecordTimes, &[], &make("")).is_empty());
    assert!(faults(Part::Control, &[], &make_for(Part::Control, "")).is_empty());
    let left = faults(
        Part::Control,
        &[],
        &make_for(
            Part::Control,
            "CREATE TABLE witness_commands_next (a INTEGER)",
        ),
    );
    assert!(
        left.iter()
            .any(|line| line.contains("`witness_commands_next` stands after the steps")),
        "{left:?}"
    );
    let cases = [
        (
            "a table of no part",
            "CREATE TABLE stray (a INTEGER)",
            "`stray` is listed by no part",
        ),
        (
            "a table of another part",
            "CREATE TABLE accounts (a INTEGER)",
            "belongs to auth",
        ),
        (
            "a table that the steps did not make",
            "DROP TABLE times",
            "`times` of record_times is listed",
        ),
        (
            "an index on a table of no part",
            "CREATE TABLE stray (a INTEGER); CREATE INDEX stray_a ON stray (a)",
            "`stray_a` is on `stray`",
        ),
        (
            "a trigger on a table of another part",
            "CREATE TABLE accounts (a INTEGER); \
             CREATE TRIGGER t AFTER INSERT ON accounts BEGIN SELECT 1; END",
            "`t` is on `accounts`",
        ),
    ];
    for (what, setup, reason) in cases {
        let found = faults(Part::RecordTimes, &[], &make(setup));
        assert!(
            found.iter().any(|line| line.contains(reason)),
            "{what}: {found:?}"
        );
    }
}
