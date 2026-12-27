//! The real steps of each store, run as the steps of its part on a state file that holds every other
//! part. Each step changes only the objects of its part and its own row of `schema_parts`, so a
//! migration that runs with no authorizer cannot reach another part.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use sqlite_base::open::Migration;
use sqlite_base::part::{self, Part};

/// The five parts of the state file, each with its steps: the four stores of this crate and the
/// small state of the query log.
fn stores() -> [(Part, &'static [Migration]); 5] {
    [
        (Part::Auth, crate::auth::MIGRATIONS),
        (Part::Control, crate::control::MIGRATIONS),
        (Part::Serials, crate::witness::MIGRATIONS),
        (Part::RecordTimes, crate::record_times::MIGRATIONS),
        (Part::QueryLog, query_log::part::MIGRATIONS),
    ]
}

/// The steps that write the header of the file, by part and version. None: the one file has one
/// application id, which its make sets. A step that writes the header fails the test, unless it is
/// listed here, and an entry that no longer writes the header fails it too.
const HEADER_WRITERS: [(Part, u32); 0] = [];

/// A row in each table of each part of the file other than `part`, so a step that writes or deletes
/// the rows of another part changes what [`outside`] reads. Each value has the type of its column,
/// with the checks and the keys off: the rows are there to be compared, not read by a store. A
/// table whose trigger refuses the row stays as the steps left it, and the test names each table
/// that holds a row.
fn seed(connection: &Connection, part: Part) -> Vec<&'static str> {
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let mut seeded = Vec::new();
    for (other, _) in stores().into_iter().filter(|(other, _)| *other != part) {
        for table in other.tables() {
            // A name of the list that the steps make and rename within a step, such as
            // `witness_commands_next`, stands in no file between steps.
            let stands: i64 = connection
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            if stands == 0 {
                continue;
            }
            let mut columns = connection
                .prepare(&format!(
                    "SELECT name, type, \"notnull\" FROM pragma_table_info('{table}')"
                ))
                .unwrap();
            let columns: Vec<(String, String, bool)> = columns
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let value = |kind: &str| match kind.to_ascii_uppercase().as_str() {
                "INTEGER" | "INT" => "1",
                "TEXT" => "'seed'",
                "BLOB" => "x'0011223344556677'",
                "REAL" => "1.5",
                _ => "1",
            };
            let names: Vec<String> = columns
                .iter()
                .map(|(name, _, _)| format!("\"{name}\""))
                .collect();
            // A null in each column that takes one first, as a trigger can refuse a stamp that a
            // new row must not hold yet, then a value in each.
            let tries = [
                columns
                    .iter()
                    .map(|(_, kind, required)| if *required { value(kind) } else { "NULL" })
                    .collect::<Vec<_>>(),
                columns.iter().map(|(_, kind, _)| value(kind)).collect(),
            ];
            for values in tries.iter().filter(|_| !names.is_empty()) {
                let insert = format!(
                    "INSERT INTO {table} ({}) VALUES ({})",
                    names.join(", "),
                    values.join(", ")
                );
                if connection.execute(&insert, []).is_ok() {
                    break;
                }
            }
            let rows: i64 = connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            if rows > 0 {
                seeded.push(*table);
            }
        }
    }
    connection
        .execute_batch("PRAGMA ignore_check_constraints = OFF; PRAGMA foreign_keys = ON")
        .unwrap();
    seeded
}

/// What a step of `part` must keep: every object that names no table of `part`, apart from the
/// shared `sqlite_sequence`, the rows of `schema_parts` of the other parts, the rows of
/// `sqlite_sequence` of the other tables, and every row of each table of another part that stands.
fn outside(connection: &Connection, part: Part) -> Vec<String> {
    let mut kept = Vec::new();
    let mut objects = connection
        .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_master ORDER BY type, name")
        .unwrap();
    let mut sequence = false;
    for object in objects
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .unwrap()
    {
        let (kind, name, table, sql) = object.unwrap();
        if name == "sqlite_sequence" {
            sequence = true;
        } else if !part.holds(&table) {
            kept.push(format!("{kind} {name} on {table}: {sql:?}"));
        }
    }
    let mut versions = connection
        .prepare("SELECT part, version FROM schema_parts WHERE part <> ?1 ORDER BY part")
        .unwrap();
    for row in versions
        .query_map([part.name()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
        })
        .unwrap()
    {
        kept.push(format!("version {:?}", row.unwrap()));
    }
    for (other, _) in stores().into_iter().filter(|(other, _)| *other != part) {
        for table in other.tables() {
            let Ok(mut rows) = connection.prepare(&format!("SELECT * FROM {table}")) else {
                continue;
            };
            let width = rows.column_count();
            let mut held: Vec<String> = rows
                .query_map([], |row| {
                    (0..width)
                        .map(|at| row.get::<_, rusqlite::types::Value>(at))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .map(|row| format!("{:?}", row.unwrap()))
                .collect();
            held.sort();
            kept.push(format!("rows of {table}: {held:?}"));
        }
    }
    if sequence {
        let mut keys = connection
            .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
            .unwrap();
        for row in keys
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
        {
            let (table, key) = row.unwrap();
            if !part.holds(&table) {
                kept.push(format!("key of {table}: {key}"));
            }
        }
    }
    kept
}

fn application_id(connection: &Connection) -> i64 {
    connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .unwrap()
}

/// Run `steps` as the steps of `part`, one by one, on a file that holds every other store at its
/// newest step with a row in its tables. Each step must keep every object and every row of the
/// other parts, their rows of `schema_parts` and their keys, and make no object that names no
/// table of a part. Only a step of [`HEADER_WRITERS`] writes the header. The first step that does
/// not is the error.
fn stays_inside(part: Part, steps: &[Migration]) -> Result<(), String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    let connection = part::make(&path).unwrap();
    for (other, others) in stores() {
        if other != part {
            part::migrate_part(&connection, &path, other, others).unwrap();
        }
    }
    let seeded = seed(&connection, part);
    for needed in [
        "accounts", "tokens", "sessions", "commands", "witness", "points",
    ] {
        assert!(
            Part::of_table(needed) == Some(part) || seeded.contains(&needed),
            "{part}: {needed} took no row"
        );
    }
    let before = outside(&connection, part);
    for (at, step) in steps.iter().enumerate() {
        let id = application_id(&connection);
        part::migrate_part(&connection, &path, part, &steps[..=at])
            .map_err(|error| format!("{part} step {}: {error}", step.version))?;
        if outside(&connection, part) != before {
            return Err(format!("{part} step {} changed another part", step.version));
        }
        let writes_header = HEADER_WRITERS.contains(&(part, step.version));
        if (application_id(&connection) != id) != writes_header {
            return Err(format!(
                "{part} step {}: the header changed {}",
                step.version, !writes_header
            ));
        }
    }
    let mut objects = connection
        .prepare("SELECT name, tbl_name FROM main.sqlite_master")
        .unwrap();
    for object in objects
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
    {
        let (name, table) = object.unwrap();
        if name != "sqlite_sequence"
            && table != part::SCHEMA_PARTS
            && Part::of_table(&table).is_none()
        {
            return Err(format!("{name} on {table} is of no part"));
        }
    }
    Ok(())
}

/// The steps of a part that no build has, by part and version. None: a file that is past a missing step
/// never gets it, because a start runs only the steps after the version of the file. So a step comes in
/// at the end, and one that is taken away for good is named here.
const GAPS: [(Part, u32); 0] = [];

/// Break: take a step out of the middle of a list.
#[test]
fn each_step_of_a_part_is_the_next_one() {
    for (part, steps) in stores() {
        let last = steps.last().map_or(0, |step| step.version);
        let numbers = (1..=last).filter(|&version| !GAPS.contains(&(part, version)));
        let own: Vec<u32> = steps.iter().map(|step| step.version).collect();
        assert_eq!(own, numbers.collect::<Vec<_>>(), "{part}");
    }
}

/// Each step of each store, run as a step of its part on a file that holds every other part with a
/// row in its tables, changes only its own part.
#[test]
fn each_real_step_changes_only_its_own_part() {
    for (part, steps) in stores() {
        assert_eq!(stays_inside(part, steps), Ok(()), "{part}");
    }
}

/// The tables of a new one-file state, made by `part::make` and the real steps of each store: each
/// table is a table of one of those parts, or `schema_parts`, and each table of each part stands,
/// bar a name that a step makes and renames within itself. A part of another crate has no steps
/// here, so a table of its list in the file fails the first rule.
fn faults_of_the_one_file(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")
        .unwrap();
    let standing: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mine: Vec<Part> = stores().iter().map(|(part, _)| *part).collect();
    let mut bad = Vec::new();
    for table in &standing {
        if table != part::SCHEMA_PARTS
            && !Part::of_table(table).is_some_and(|part| mine.contains(&part))
        {
            bad.push(format!(
                "the table `{table}` is no table of a part with steps here"
            ));
        }
    }
    for part in &mine {
        for table in part.tables() {
            let within = *table == "witness_commands_next";
            if !within && !standing.iter().any(|name| name == table) {
                bad.push(format!("the table `{table}` of {part} does not stand"));
            }
            if within && standing.iter().any(|name| name == table) {
                bad.push(format!("the table `{table}` stands after the steps"));
            }
        }
    }
    bad
}

/// A new state file with every part migrated holds the tables of the parts and `schema_parts`, and
/// nothing else, and each rule fails on a file that breaks it: a stray table, a missing one, and a
/// name of a step that stands.
#[test]
fn the_one_file_holds_the_tables_of_its_parts_and_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    let connection = part::make(&path).unwrap();
    for (part, steps) in stores() {
        part::migrate_part(&connection, &path, part, steps).unwrap();
    }
    assert_eq!(faults_of_the_one_file(&connection), Vec::<String>::new());
    connection
        .execute_batch("CREATE TABLE stray (a INTEGER)")
        .unwrap();
    assert!(faults_of_the_one_file(&connection)[0].contains("`stray` is no table of a part"));
    connection
        .execute_batch("DROP TABLE stray; CREATE TABLE witness_commands_next (a INTEGER)")
        .unwrap();
    assert!(faults_of_the_one_file(&connection)[0].contains("`witness_commands_next` stands"));
    connection
        .execute_batch(
            "DROP TABLE witness_commands_next; PRAGMA foreign_keys = OFF; DROP TABLE points",
        )
        .unwrap();
    assert!(
        faults_of_the_one_file(&connection)[0].contains("`points` of record_times does not stand")
    );
}

/// A step of the ledger that writes or deletes a row of another part, by a name in any quotes, is
/// the error of [`stays_inside`], so the test above can fail. Break: compare the objects alone,
/// and each of these steps passes.
#[test]
fn a_step_that_writes_another_part_fails_the_check() {
    let next = crate::control::MIGRATIONS
        .iter()
        .map(|step| step.version)
        .max()
        .unwrap_or(0)
        + 1;
    for statements in [
        "DELETE FROM 'accounts'",
        "UPDATE \"tokens\" SET label = 'x'",
        "DELETE FROM [sessions]",
        "DELETE FROM `witness`",
        "UPDATE points SET revision = revision + 1",
    ] {
        let mut steps: Vec<Migration> = crate::control::MIGRATIONS
            .iter()
            .map(|step| Migration {
                version: step.version,
                statements: step.statements,
            })
            .collect();
        steps.push(Migration {
            version: next,
            statements,
        });
        assert_eq!(
            stays_inside(Part::Control, &steps),
            Err(format!("control step {next} changed another part")),
            "{statements}"
        );
    }
}

/// The words before a name in a statement. SQLite takes a text in single quotes for a name where
/// a name stands, so a quoted text after one of them is a name.
const BEFORE_A_NAME: [&str; 8] = [
    "from",
    "into",
    "update",
    "table",
    "join",
    "references",
    "on",
    "exists",
];

/// The names that the statements of `steps` can reach, in lowercase, with comments left out: each
/// word outside quotes, and each text in single quotes that follows a word of [`BEFORE_A_NAME`].
fn names(steps: &[Migration]) -> Vec<String> {
    let mut names = Vec::new();
    for step in steps {
        let mut text = step.statements.chars().peekable();
        let (mut word, mut last) = (String::new(), String::new());
        while let Some(letter) = text.next() {
            match letter {
                '-' if text.peek() == Some(&'-') => {
                    for skipped in text.by_ref() {
                        if skipped == '\n' {
                            break;
                        }
                    }
                }
                '/' if text.peek() == Some(&'*') => {
                    let mut previous = ' ';
                    for skipped in text.by_ref() {
                        if previous == '*' && skipped == '/' {
                            break;
                        }
                        previous = skipped;
                    }
                }
                '\'' => {
                    let quoted: String =
                        text.by_ref().take_while(|letter| *letter != '\'').collect();
                    if BEFORE_A_NAME.contains(&last.as_str()) {
                        names.push(quoted.to_ascii_lowercase());
                    }
                    last.clear();
                }
                letter if letter.is_ascii_alphanumeric() || letter == '_' => {
                    word.push(letter.to_ascii_lowercase());
                    continue;
                }
                letter if letter.is_whitespace() => {}
                _ => last.clear(),
            }
            if !word.is_empty() {
                last = std::mem::take(&mut word);
                names.push(last.clone());
            }
        }
        if !word.is_empty() {
            names.push(word);
        }
    }
    names
}

/// The words of the steps of a part that are a name of a table of another part and name no table
/// there: the column `store` of `query_log_store`, beside the table `store` of the witness.
const COLUMNS: [(Part, &str); 1] = [(Part::QueryLog, "store")];

/// No statement of the steps of a store names a table of another part, outside its comments: by a
/// word, in double quotes, in brackets, in backticks, or in single quotes where a name stands. A
/// step can reach a table whose fixture row a trigger kept out, so this reads the text of each step
/// too. Break: add `DELETE FROM 'accounts'` to a step of the ledger, and the test names it.
#[test]
fn no_real_step_names_a_table_of_another_part() {
    for (part, steps) in stores() {
        for name in names(steps) {
            if COLUMNS.contains(&(part, name.as_str())) {
                continue;
            }
            if let Some(other) = Part::of_table(&name) {
                assert_eq!(other, part, "a step of {part} names {name} of {other}");
            }
        }
    }
}

/// The scan finds a name in each quote where a name stands, and passes over a quoted value and a
/// comment. Break: skip texts in single quotes, and `DELETE FROM 'accounts'` names nothing.
#[test]
fn the_scan_finds_a_quoted_name_and_passes_over_a_value() {
    let step = |statements| Migration {
        version: 1,
        statements,
    };
    let found = names(&[step(
        "DELETE FROM 'accounts'; UPDATE \"tokens\" SET kind = 'sessions';
         -- points
         INSERT INTO [witness] VALUES ('times'); DROP TABLE IF EXISTS 'store';",
    )]);
    for name in ["accounts", "tokens", "witness", "store"] {
        assert!(found.iter().any(|found| found == name), "{name}: {found:?}");
    }
    for value in ["sessions", "points", "times"] {
        assert!(
            !found.iter().any(|found| found == value),
            "{value}: {found:?}"
        );
    }
}
