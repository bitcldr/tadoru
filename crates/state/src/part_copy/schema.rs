//! The schema of a part as the copy reads it: the objects of `sqlite_master` as rows, the
//! reference that the steps of the part make, and the rule that holds the source to it.

use rusqlite::Connection;
use sqlite_base::open::Migration;
use sqlite_base::part::{Part, SCHEMA_PARTS};

use super::Source;

/// The text that SQLite writes for `sqlite_sequence` when it makes it.
const SEQUENCE_TEXT: &str = "CREATE TABLE sqlite_sequence(name,seq)";

/// How the text of each kind of object starts in `sqlite_master`. SQLite writes the keywords
/// itself, with one space after them and the name of the object next, with no name of a database.
const PREFIXES: [&str; 5] = [
    "CREATE TABLE ",
    "CREATE UNIQUE INDEX ",
    "CREATE INDEX ",
    "CREATE TRIGGER ",
    "CREATE VIEW ",
];

/// One row of `sqlite_master`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Object {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) table: String,
    pub(crate) sql: Option<String>,
}

impl Object {
    /// Whether the object is the one named `name`, in any case.
    pub(super) fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Whether the object is of `part`: it is a table of the part, or it is on one.
    pub(super) fn of(&self, part: Part) -> bool {
        part.holds(&self.table) || part.holds(&self.name)
    }
}

impl std::fmt::Display for Object {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the {} {:?} on {:?}",
            self.kind, self.name, self.table
        )
    }
}

/// The rows of `sqlite_master` of the schema `schema`, in the order of their rowids.
pub(crate) fn objects(connection: &Connection, schema: &str) -> rusqlite::Result<Vec<Object>> {
    let mut statement = connection.prepare(&format!(
        "SELECT type, name, tbl_name, sql FROM {}.sqlite_master ORDER BY rowid",
        quoted(schema)
    ))?;
    statement
        .query_map([], |row| {
            Ok(Object {
                kind: row.get(0)?,
                name: row.get(1)?,
                table: row.get(2)?,
                sql: row.get(3)?,
            })
        })?
        .collect()
}

/// The reference of a part at `version`: a database in memory made by each of `steps` up to it,
/// each in its own transaction with foreign keys off, as the migration of a part runs them. So the
/// texts in its `sqlite_master` are the texts that a file migrated to `version` holds. The steps
/// are code of the build, not input.
pub(crate) fn reference(steps: &[Migration], version: u32) -> rusqlite::Result<Connection> {
    let reference = Connection::open_in_memory()?;
    reference.pragma_update(None, "foreign_keys", "OFF")?;
    for step in steps.iter().filter(|step| step.version <= version) {
        reference.execute_batch("BEGIN IMMEDIATE")?;
        if let Err(error) = reference.execute_batch(step.statements) {
            let _ = reference.execute_batch("ROLLBACK");
            return Err(error);
        }
        reference.execute_batch("COMMIT")?;
    }
    Ok(reference)
}

/// The objects of the reference less `sqlite_sequence`, which SQLite makes for a table with
/// `AUTOINCREMENT`, and that table where it stands.
pub(crate) fn split_sequence(objects: Vec<Object>) -> (Vec<Object>, Option<Object>) {
    let (sequence, rest): (Vec<Object>, Vec<Object>) = objects
        .into_iter()
        .partition(|object| object.is("sqlite_sequence"));
    (rest, sequence.into_iter().next())
}

/// Whether two sets of objects are the same, whatever their order.
pub(super) fn same(left: &[Object], right: &[Object]) -> bool {
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort();
    right.sort();
    left == right
}

/// Hold the objects `found` of the source to the objects `wanted` of the reference of `part`, and
/// give the first difference. `schema_parts` is checked by the caller.
pub(crate) fn hold(
    part: Part,
    source: Source,
    found: &[Object],
    wanted: &[Object],
    sequence: Option<&Object>,
) -> Result<(), String> {
    let wanted_name = |object: &Object| wanted.iter().any(|own| own.is(&object.name));
    let mut own = Vec::new();
    for object in found {
        // The table of the versions is the file's, and no part holds it. Only a table takes the
        // name: a trigger of that name stands beside the table, and is read as damage.
        if object.is(SCHEMA_PARTS) {
            if object.kind != "table" {
                return Err(format!(
                    "{object} is not the table of the versions of the parts"
                ));
            }
            continue;
        }
        if object.is("sqlite_sequence") {
            let text = (
                object.kind.as_str(),
                object.table.as_str(),
                object.sql.as_deref(),
            );
            if text != ("table", "sqlite_sequence", Some(SEQUENCE_TEXT)) {
                return Err(format!("{object} is not the table of the keys"));
            }
            continue;
        }
        if object.of(part) || wanted_name(object) {
            own.push(object.clone());
            continue;
        }
        if source == Source::Alone {
            return Err(format!("{object} is no object of the part"));
        }
        // A table of another part is held by the copy of that part. Every other object is read for
        // a name of a table of this part: a trigger or a view that reaches it, or an index whose
        // text puts it on a table of this part while its row names a table of another part.
        if object.kind != "table"
            && let Some(name) = object
                .sql
                .as_deref()
                .and_then(|sql| super::scan::named(sql, part))
        {
            return Err(format!("{object} names {name}, a table of the part"));
        }
    }
    if sequence.is_some() && !found.iter().any(|object| object.is("sqlite_sequence")) {
        return Err(String::from("the source holds no table sqlite_sequence"));
    }
    if let Some(extra) = own.iter().find(|object| !wanted.contains(object)) {
        return Err(format!("{extra} is not the one of the part, with its text"));
    }
    if let Some(missing) = wanted.iter().find(|object| !own.contains(object)) {
        return Err(format!("{missing} is missing, or not as the part makes it"));
    }
    if own.len() != wanted.len() {
        return Err(String::from("an object of the part stands twice"));
    }
    Ok(())
}

/// The text `sql` of an object of the reference, made to put the object in the schema `into`: the
/// name of the schema after the keywords that SQLite writes. `None` for a text that does not start
/// as SQLite writes one.
pub(super) fn placed(sql: &str, into: &str) -> Option<String> {
    PREFIXES.iter().find_map(|prefix| {
        sql.strip_prefix(prefix)
            .map(|rest| format!("{prefix}{}.{rest}", quoted(into)))
    })
}

/// The columns that a copy of the rows of `table` names, from the reference: `rowid` first where
/// the table has one, then each column that is not hidden or generated, in their order.
pub(super) fn columns(reference: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let without: i64 = reference.query_row(
        "SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    let mut statement = reference
        .prepare("SELECT name FROM pragma_table_xinfo(?1, 'main') WHERE hidden = 0 ORDER BY cid")?;
    let named = statement
        .query_map([table], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(match without {
        0 => std::iter::once(String::from("rowid"))
            .chain(named)
            .collect(),
        _ => named,
    })
}

/// `name` as a name in SQL, in double quotes.
pub(super) fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Whether `name` is a plain name of a schema: a letter or `_`, then letters, digits and `_`.
pub(super) fn plain(name: &str) -> bool {
    let mut letters = name.chars();
    letters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && letters.all(|letter| letter.is_ascii_alphanumeric() || letter == '_')
}
