//! The attach of the source of a copy, to read alone.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rusqlite::limits::Limit;
use rusqlite::{Connection, OptionalExtension as _};
use sqlite_base::StoreError;

use super::MAX_VALUE_BYTES;

/// Attach the database at `path` to `connection` as `name`, to read alone: the source of a copy.
/// It never makes a file, and follows no link at the name where the connection was opened with
/// the flags of a store. The connection must take a `file:` name, as one opened with the flags of
/// a store does: the attach checks that the database it opened is the file of `path`.
///
/// SQLite reads the header and the schema of the file at the attach. So a source whose header or
/// schema does not read, such as schema text that SQLite cannot parse or a cell of the schema past
/// [`MAX_VALUE_BYTES`], refuses here with [`StoreError::NotADatabase`]: for the copy, every part of
/// it does not read. The connection holds that limit for the attach alone.
///
/// # Errors
///
/// [`StoreError::NotADatabase`] where the file is damaged, and [`StoreError::Unopenable`] where
/// the file does not open for another cause, where `name` is not a plain name, or where the
/// connection opened another file than `path`.
pub fn attach(connection: &Connection, path: &Path, name: &str) -> Result<(), StoreError> {
    let refused = |problem: String| StoreError::Unopenable {
        path: path.to_path_buf(),
        problem,
    };
    if !super::schema::plain(name)
        || ["main", "temp"]
            .iter()
            .any(|own| name.eq_ignore_ascii_case(own))
    {
        return Err(refused(format!(
            "{name:?} is not a plain name of a schema for the source"
        )));
    }
    let resolved = sqlite_base::open::resolved(path)?;
    let uri = format!("file:{}?mode=ro", uri_path(&resolved));
    // SQLite reads the schema of the file at the attach, so the limit of the copy holds there too:
    // a cell of the schema past it fails at once, and no more of it is read into memory.
    let length = connection
        .set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let attached = crate::short_read::hooks::attaching(name).and_then(|()| {
        connection.execute("ATTACH DATABASE ?1 AS ?2", rusqlite::params![uri, name])
    });
    let restored = connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, length);
    attached.map_err(|error| {
        // A header that SQLite refuses with a plain error, not a code of damage, is damage too: a
        // text encoding of UTF-16, which a new file in UTF-8 cannot attach, and a file format
        // that this SQLite does not read.
        let header = error.to_string().contains("same text encoding")
            || error.to_string().contains("unsupported file format");
        match error.sqlite_error_code() {
            // A file that ends inside a page is damage, as `crate::short_read` says, and not the
            // error of the disk that SQLite words it as.
            _ if crate::short_read::is_cut(&error) => damaged(path, &error),
            Some(rusqlite::ErrorCode::TooBig) => damaged(path, &error),
            Some(rusqlite::ErrorCode::Unknown) if header => damaged(path, &error),
            _ => StoreError::unopenable(path, &error),
        }
    })?;
    restored.map_err(|error| StoreError::unopenable(path, &error))?;
    let opened: Option<String> = connection
        .query_row(
            "SELECT file FROM pragma_database_list WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::unopenable(path, &error))?;
    if opened.as_deref().map(Path::new) != Some(resolved.as_path()) {
        let _ = connection.execute("DETACH DATABASE ?1", [name]);
        return Err(refused(format!(
            "the connection opened {opened:?} in place of it: it takes no file: name"
        )));
    }
    Ok(())
}

fn damaged(path: &Path, error: &rusqlite::Error) -> StoreError {
    StoreError::NotADatabase {
        path: path.to_path_buf(),
        problem: crate::short_read::words(error),
    }
}

/// `path` as the path of a `file:` name of SQLite: each octet but a letter, a digit, `-`, `.`, `_`,
/// `~` and `/` as `%XX`, so a `?`, a `#` or a `%` in the path is part of the path.
fn uri_path(path: &Path) -> String {
    let mut uri = String::new();
    for &octet in path.as_os_str().as_bytes() {
        match octet {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                uri.push(char::from(octet));
            }
            other => uri.push_str(&format!("%{other:02X}")),
        }
    }
    uri
}
