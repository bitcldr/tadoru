//! A property of the authorizer: random statements over the tables of every part, and random
//! pragmas with arguments, prepared on the connection of each part. Each one that names a table
//! outside the part, a database other than `main`, or a pragma off its list fails at its prepare.
//! Each one inside prepares.
//!
//! The rule that the test holds the authorizer to is written here by hand, with the
//! tables of the fixtures, and not read from the crate.

use rusqlite::Connection;

use super::{TABLES, denied, open, root, tables};
use crate::part::Part;

/// A small generator of the cases, seeded, so a failure comes back with the same seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        // xorshift64*.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, count: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(count).unwrap_or(1)).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }

    /// `text` with each ASCII letter in a random case, as SQLite reads names.
    fn cased(&mut self, text: &str) -> String {
        text.chars()
            .map(|letter| match self.below(2) {
                0 => letter.to_ascii_uppercase(),
                _ => letter.to_ascii_lowercase(),
            })
            .collect()
    }
}

/// The tables that every part reads.
const SHARED: [&str; 3] = ["schema_parts", "sqlite_master", "sqlite_sequence"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    ReadColumn,
    ReadNone,
    ReadExists,
    Insert,
    Update,
    Delete,
    Drop,
    Index,
    Alter,
}

const KINDS: [Kind; 9] = [
    Kind::ReadColumn,
    Kind::ReadNone,
    Kind::ReadExists,
    Kind::Insert,
    Kind::Update,
    Kind::Delete,
    Kind::Drop,
    Kind::Index,
    Kind::Alter,
];

/// The name of a database before a table: none, `main` or `temp`, each in any case.
const SCHEMAS: [&str; 3] = ["", "main", "temp"];

/// What the rule allows a statement of `kind` over `table` in `schema`, for `part`.
fn statement_allowed(part: Part, kind: Kind, schema: &str, table: &str) -> bool {
    let main = schema.is_empty() || schema.eq_ignore_ascii_case("main");
    let own = tables(part).iter().any(|t| t.eq_ignore_ascii_case(table));
    let shared = SHARED.iter().any(|t| t.eq_ignore_ascii_case(table));
    match kind {
        Kind::ReadColumn | Kind::ReadNone | Kind::ReadExists => main && (own || shared),
        Kind::Insert | Kind::Update | Kind::Delete => main && own,
        Kind::Drop | Kind::Index | Kind::Alter => false,
    }
}

fn statement(kind: Kind, schema: &str, table: &str, column: &str) -> String {
    let name = match schema.is_empty() {
        true => table.to_owned(),
        false => format!("{schema}.{table}"),
    };
    match kind {
        Kind::ReadColumn => format!("SELECT {column} FROM {name}"),
        Kind::ReadNone => format!("SELECT count(*) FROM {name}"),
        Kind::ReadExists => format!("SELECT EXISTS (SELECT 1 FROM {name})"),
        Kind::Insert => format!("INSERT INTO {name} DEFAULT VALUES"),
        Kind::Update => format!("UPDATE {name} SET {column} = NULL"),
        Kind::Delete => format!("DELETE FROM {name}"),
        Kind::Drop => format!("DROP TABLE {name}"),
        // The name of a database goes before the name of the index.
        Kind::Index => match schema.is_empty() {
            true => format!("CREATE INDEX drawn ON {table} ({column})"),
            false => format!("CREATE INDEX {schema}.drawn ON {table} ({column})"),
        },
        Kind::Alter => format!("ALTER TABLE {name} ADD COLUMN drawn TEXT"),
    }
}

/// The pragmas that the draw names, those of the list and others.
const PRAGMAS: [&str; 18] = [
    "busy_timeout",
    "journal_size_limit",
    "foreign_key_check",
    "integrity_check",
    "quick_check",
    "wal_checkpoint",
    "incremental_vacuum",
    "secure_delete",
    "synchronous",
    "journal_mode",
    "writable_schema",
    "foreign_keys",
    "table_info",
    "page_count",
    "cache_size",
    "application_id",
    "ignore_check_constraints",
    "no_such_pragma",
];

/// The arguments that the draw gives a pragma, beside the names of the tables.
const ARGUMENTS: [&str; 12] = [
    "TRUNCATE", "passive", "RESTART", "FULL", "16", "-1", "0", "ON", "OFF", "FAST", "WAL", "DELETE",
];

/// What the rule allows the pragma `name` with `value` in `schema`, for `part`.
fn pragma_allowed(part: Part, schema: &str, name: &str, value: Option<&str>) -> bool {
    let main = schema.is_empty() || schema.eq_ignore_ascii_case("main");
    let maintains = matches!(part, Part::Auth | Part::Control);
    let own = |table: &str| tables(part).iter().any(|t| t.eq_ignore_ascii_case(table));
    let allowed = match (name.to_ascii_lowercase().as_str(), value) {
        ("busy_timeout", _) | ("journal_size_limit", None) => true,
        ("foreign_key_check" | "integrity_check" | "quick_check", Some(table)) => own(table),
        ("wal_checkpoint", Some(mode)) => {
            maintains
                && (mode.eq_ignore_ascii_case("truncate") || mode.eq_ignore_ascii_case("passive"))
        }
        ("incremental_vacuum", None) => maintains,
        ("incremental_vacuum", Some(pages)) => {
            maintains && pages.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    };
    main && allowed
}

fn pragma(draw: &mut Draw, schema: &str, name: &str, value: Option<&str>) -> String {
    let name = match schema.is_empty() {
        true => name.to_owned(),
        false => format!("{schema}.{name}"),
    };
    let Some(value) = value else {
        return format!("PRAGMA {name}");
    };
    // A number is written bare, and a name bare or in either quote.
    let numeric = value.bytes().all(|b| b.is_ascii_digit() || b == b'-');
    let written = match (numeric, draw.below(3)) {
        (true, _) | (false, 0) => value.to_owned(),
        (false, 1) => format!("'{value}'"),
        (false, _) => format!("\"{value}\""),
    };
    match draw.below(2) {
        0 => format!("PRAGMA {name}({written})"),
        _ => format!("PRAGMA {name} = {written}"),
    }
}

/// The prepare of `sql` matches the rule. A refusal by the authorizer is the only failure that a
/// statement over a database that stands may meet. A statement over `temp`, where no table
/// stands, may also fail because SQLite finds no such table.
fn check(connection: &Connection, part: Part, sql: &str, allowed: bool, temp: bool) {
    match (connection.prepare(sql), allowed) {
        (Ok(_), true) => {}
        (Ok(_), false) => panic!("{part}: {sql} prepared, and the rule refuses it"),
        (Err(error), true) => panic!("{part}: {sql} failed with {error}, and the rule allows it"),
        (Err(error), false) => {
            assert!(denied(&error) || temp, "{part}: {sql} failed with {error}");
        }
    }
}

/// Random statements and random pragmas on the connection of each part prepare exactly where the
/// rule written here allows them. Break: allow a pragma by its name alone, and
/// `integrity_check(<a table of another part>)` prepares; allow a write of a shared table, and
/// `DELETE FROM schema_parts` prepares.
#[test]
fn random_statements_and_pragmas_prepare_exactly_where_the_rule_allows() {
    let (dir, _path) = root();
    let every: Vec<&str> = TABLES
        .iter()
        .flat_map(|(_, tables)| tables.iter().copied())
        .chain(SHARED)
        .collect();
    let mut draw = Draw(0x5444_5354_0001_0001);
    for part in Part::ALL {
        let connection = open(dir.path(), part);
        for _ in 0..1500 {
            let schema = draw_schema(&mut draw);
            let schema = draw.cased(schema);
            let table = *draw.pick(&every);
            let table = draw.cased(table);
            let kind = *draw.pick(&KINDS);
            let column = match table.to_ascii_lowercase().as_str() {
                "schema_parts" => "version",
                "sqlite_master" => "name",
                "sqlite_sequence" => "seq",
                _ => "value",
            };
            let sql = statement(kind, &schema, &table, column);
            let allowed = statement_allowed(part, kind, &schema, &table);
            // A write of a table of SQLite is refused by SQLite too, before the authorizer or after.
            let schema_table = table.to_ascii_lowercase().starts_with("sqlite_")
                && !matches!(kind, Kind::ReadColumn | Kind::ReadNone | Kind::ReadExists);
            check(
                &connection,
                part,
                &sql,
                allowed,
                schema.eq_ignore_ascii_case("temp") || schema_table,
            );

            let schema = draw_schema(&mut draw);
            let schema = draw.cased(schema);
            let name = *draw.pick(&PRAGMAS);
            let name = draw.cased(name);
            let value = match draw.below(3) {
                0 => None,
                1 => {
                    let table = *draw.pick(&every);
                    Some(draw.cased(table))
                }
                _ => Some((*draw.pick(&ARGUMENTS)).to_owned()),
            };
            let sql = pragma(&mut draw, &schema, &name, value.as_deref());
            let allowed = pragma_allowed(part, &schema, &name, value.as_deref());
            check(&connection, part, &sql, allowed, false);
        }
    }
}

fn draw_schema(draw: &mut Draw) -> &'static str {
    // Mostly no name, as the statements of the stores are written.
    match draw.below(4) {
        0 => SCHEMAS[1],
        1 => SCHEMAS[2],
        _ => SCHEMAS[0],
    }
}
