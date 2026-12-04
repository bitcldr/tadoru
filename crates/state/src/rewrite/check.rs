//! The check of a copy against its source, on the connection that holds the source with the copy
//! attached as `out`.

use rusqlite::Connection;

use sqlite_base::part::SCHEMA_PARTS;

use super::{Check, Spec, Versions};

/// The bytes of the pages in use of `schema`.
pub(super) fn live_bytes(connection: &Connection, schema: &str) -> Result<u64, String> {
    let page_size = pragma(connection, schema, "page_size")?;
    let page_count = pragma(connection, schema, "page_count")?;
    let free = pragma(connection, schema, "freelist_count")?;
    Ok(page_count.saturating_sub(free).saturating_mul(page_size))
}

/// A number from `PRAGMA schema.name`.
fn pragma(connection: &Connection, schema: &str, name: &str) -> Result<u64, String> {
    connection
        .query_row(&format!("PRAGMA {schema}.{name}"), [], |row| {
            row.get::<_, i64>(0)
        })
        .map(i64::unsigned_abs)
        .map_err(|error| format!("reading {name}: {error}"))
}

/// Refuse a source whose schema is not the newest of this build, or that is no store of its kind.
pub(super) fn schema(connection: &Connection, spec: &Spec) -> Result<(), String> {
    let not_ours = || String::from("it is not a database of this server");
    let has = |table: &str| -> Result<bool, String> {
        connection
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = ?1)",
                [table],
                |row| row.get(0),
            )
            .map_err(|error| format!("reading its schema: {error}"))
    };
    match spec.versions {
        Versions::Store(newest) => {
            if !has("schema_version")? {
                return Err(not_ours());
            }
            let version: Option<u32> = connection
                .query_row("SELECT MAX(version) FROM main.schema_version", [], |row| {
                    row.get(0)
                })
                .map_err(|error| format!("reading its version: {error}"))?;
            versioned(version.unwrap_or(0), newest, "it")?;
        }
        Versions::Parts(parts) => {
            if !has(SCHEMA_PARTS)? {
                return Err(not_ours());
            }
            let mut statement = connection
                .prepare(&format!("SELECT part, version FROM main.{SCHEMA_PARTS}"))
                .map_err(|error| format!("reading its versions: {error}"))?;
            let found = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
                })
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
                .map_err(|error| format!("reading its versions: {error}"))?;
            for (name, version) in &found {
                let Some((part, steps)) = parts.iter().find(|(part, _)| part.name() == name) else {
                    return Err(format!(
                        "it holds the part {name}, which this build keeps in a file of its own, \
                         so a later build wrote it"
                    ));
                };
                let newest = steps.iter().map(|step| step.version).max().unwrap_or(0);
                versioned(*version, newest, &format!("its part {part}"))?;
            }
            if let Some((part, _)) = parts
                .iter()
                .find(|(part, _)| !found.iter().any(|(name, _)| name == part.name()))
            {
                return Err(format!(
                    "it holds no part {part}. Start the server once, so that it brings the file \
                     up, stop it, and run this again"
                ));
            }
        }
    }
    for table in spec.tables {
        if !has(table)? {
            return Err(not_ours());
        }
    }
    if pragma_i64(connection, "main", "application_id")? != spec.application_id {
        return Err(not_ours());
    }
    Ok(())
}

/// Refuse a version of a schema that is not `newest`, the newest of this build. `what` names the
/// store, `it`, or a part of the state file.
fn versioned(version: u32, newest: u32, what: &str) -> Result<(), String> {
    if version < newest {
        return Err(format!(
            "{what} is at schema version {version}, and this build writes {newest}. Start the \
             server once, so that it brings the store up, stop it, and run this again. The start \
             serves, so the query log can take new rows meanwhile, which the rewrite then keeps as \
             rows"
        ));
    }
    if version > newest {
        return Err(format!(
            "{what} is at schema version {version}, which a later build wrote, and this build \
             knows {newest}"
        ));
    }
    Ok(())
}

/// A signed number from `PRAGMA schema.name`.
fn pragma_i64(connection: &Connection, schema: &str, name: &str) -> Result<i64, String> {
    connection
        .query_row(&format!("PRAGMA {schema}.{name}"), [], |row| row.get(0))
        .map_err(|error| format!("reading {name}: {error}"))
}

/// Check the copy `out` against the source `main`. The reason where it fails.
pub(super) fn check(connection: &Connection, spec: &Spec) -> Result<(), String> {
    let pragma = match spec.check {
        Check::Integrity => "PRAGMA out.integrity_check",
        Check::Quick => "PRAGMA out.quick_check",
    };
    let answer: String = connection
        .query_row(pragma, [], |row| row.get(0))
        .map_err(|error| format!("{pragma}: {error}"))?;
    if answer != "ok" {
        return Err(format!("{pragma} answered {answer:?}"));
    }
    for (name, wanted) in [
        ("page_size", pragma_i64(connection, "main", "page_size")?),
        (
            "user_version",
            pragma_i64(connection, "main", "user_version")?,
        ),
        (
            "application_id",
            pragma_i64(connection, "main", "application_id")?,
        ),
        ("auto_vacuum", 2),
        ("freelist_count", 0),
    ] {
        let found = pragma_i64(connection, "out", name)?;
        if found != wanted {
            return Err(format!("its {name} is {found}"));
        }
    }
    let objects = |schema: &str| -> Result<Vec<[Option<String>; 4]>, String> {
        let mut statement = connection
            .prepare(&format!(
                "SELECT type, name, tbl_name, sql FROM {schema}.sqlite_schema ORDER BY type, name"
            ))
            .map_err(|error| format!("reading the schema: {error}"))?;
        statement
            .query_map([], |row| {
                Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
            })
            .and_then(Iterator::collect)
            .map_err(|error| format!("reading the schema: {error}"))
    };
    let tables: Vec<String> = {
        let source = objects("main")?;
        if source != objects("out")? {
            return Err(String::from("its schema differs"));
        }
        source
            .into_iter()
            .filter(|[kind, ..]| kind.as_deref() == Some("table"))
            .filter_map(|[_, name, ..]| name)
            .collect()
    };
    for table in &tables {
        if spec.lists && table == "stats_lists_pages" {
            forgotten(connection)?;
            continue;
        }
        same_rows(connection, table)?;
    }
    Ok(())
}

/// The one row that the copy of the query log changes: the count of the pages of the lists,
/// forgotten with its epoch one higher, and its sum of changes kept.
fn forgotten(connection: &Connection) -> Result<(), String> {
    let row = |schema: &str| -> Result<Vec<(i64, i64, i64, i64)>, String> {
        let mut statement = connection
            .prepare(&format!(
                "SELECT id, pages, known, epoch FROM {schema}.stats_lists_pages ORDER BY id"
            ))
            .map_err(|error| format!("reading stats_lists_pages: {error}"))?;
        statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .and_then(Iterator::collect)
            .map_err(|error| format!("reading stats_lists_pages: {error}"))
    };
    let expected: Vec<_> = row("main")?
        .into_iter()
        .map(|(id, pages, _, epoch)| (id, pages, 0, epoch + 1))
        .collect();
    match row("out")? == expected {
        true => Ok(()),
        false => Err(String::from("its rows of stats_lists_pages differ")),
    }
}

/// An identifier quoted for SQL.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The `ORDER BY` of the b-tree of `table`: its rowid, or the key of a table without one, with the
/// collation and the order of each column, so neither side sorts.
fn tree_order(connection: &Connection, table: &str) -> Result<(String, String), String> {
    let failed = |error: rusqlite::Error| format!("reading the layout of {table}: {error}");
    let without_rowid: bool = connection
        .query_row(
            "SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .map_err(failed)?;
    if !without_rowid {
        return Ok((String::from("rowid, *"), String::from("rowid")));
    }
    let index: String = connection
        .query_row(
            "SELECT name FROM pragma_index_list(?1, 'main') WHERE origin = 'pk'",
            [table],
            |row| row.get(0),
        )
        .map_err(failed)?;
    let mut statement = connection
        .prepare(
            "SELECT name, desc, coll FROM pragma_index_xinfo(?1, 'main') WHERE key = 1
              ORDER BY seqno",
        )
        .map_err(failed)?;
    let columns: Vec<String> = statement
        .query_map([&index], |row| {
            let name: String = row.get(0)?;
            let descending: bool = row.get(1)?;
            let collation: String = row.get(2)?;
            Ok(format!(
                "{} COLLATE {}{}",
                quoted(&name),
                quoted(&collation),
                if descending { " DESC" } else { "" }
            ))
        })
        .and_then(Iterator::collect)
        .map_err(failed)?;
    if columns.is_empty() {
        return Err(format!("{table} has no key"));
    }
    Ok((String::from("*"), columns.join(", ")))
}

/// Compare every row of `table` in the source and the copy, each with its rowid or its key, in the
/// order of the b-tree, two rows at a time. An entry whose values moved to another
/// rowid differs.
fn same_rows(connection: &Connection, table: &str) -> Result<(), String> {
    let (columns, order) = tree_order(connection, table)?;
    let failed = |error: rusqlite::Error| format!("reading {table}: {error}");
    let mut source = connection
        .prepare(&format!(
            "SELECT {columns} FROM main.{} ORDER BY {order}",
            quoted(table)
        ))
        .map_err(failed)?;
    let mut copy = connection
        .prepare(&format!(
            "SELECT {columns} FROM out.{} ORDER BY {order}",
            quoted(table)
        ))
        .map_err(failed)?;
    let width = source.column_count();
    if copy.column_count() != width {
        return Err(format!("the columns of {table} differ"));
    }
    let mut source = source.query([]).map_err(failed)?;
    let mut copy = copy.query([]).map_err(failed)?;
    loop {
        match (source.next().map_err(failed)?, copy.next().map_err(failed)?) {
            (None, None) => return Ok(()),
            (Some(one), Some(other)) => {
                for column in 0..width {
                    if one.get_ref(column).map_err(failed)?
                        != other.get_ref(column).map_err(failed)?
                    {
                        return Err(format!("a row of {table} differs"));
                    }
                }
            }
            _ => return Err(format!("the count of the rows of {table} differs")),
        }
    }
}
