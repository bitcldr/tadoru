//! The open of `sqlite-base`, with the functions that the migrations of the query log call.
//!
//! The copy of version 20 turns the text of each address into its bytes with `packed_address`, and
//! marks its statements with `copy_reached`. SQLite looks a function up when it prepares a
//! statement, and the runner of the migrations prepares each statement of a step in turn. So every
//! open that can apply a step registers both functions first: each open function here gives the
//! prepare of its steps a first part that registers them. Every other item is the one of
//! `sqlite-base`.

use std::path::Path;

use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
pub(crate) use sqlite_base::open::*;

use crate::address;
use crate::error::StoreError;
use crate::gate::{self, Point};

/// Register the functions of the migrations on `connection`, whose file is `path`.
///
/// - `packed_address(text)`: the bytes of the address that the text writes, as the writer binds
///   them, or NULL for NULL and for a text that does not read as an address. A read of such a text
///   gives no address today too.
/// - `copy_reached(label)`: NULL. In a test it holds the step at the gate that the label names, so
///   a test can stop the process between two statements of the copy. Elsewhere it does nothing.
pub(crate) fn register(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    let failed = |error: rusqlite::Error| StoreError::unopenable(path, &error);
    connection
        .create_scalar_function("packed_address", 1, flags, |context| {
            let bytes = match context.get_raw(0) {
                ValueRef::Text(text) => std::str::from_utf8(text)
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .map(|found| address::Packed::of(found).bytes().to_vec()),
                _ => None,
            };
            Ok(bytes)
        })
        .map_err(failed)?;
    let file = path.to_path_buf();
    connection
        .create_scalar_function(
            "copy_reached",
            1,
            FunctionFlags::SQLITE_UTF8,
            move |context| {
                if let ValueRef::Text(label) = context.get_raw(0)
                    && let Some(point) = copy_point(label)
                {
                    gate::reach(point, &file);
                }
                Ok(None::<i64>)
            },
        )
        .map_err(failed)
}

/// The gate of a label of `copy_reached`.
fn copy_point(label: &[u8]) -> Option<Point> {
    match label {
        b"copied" => Some(Point::CopyCopied),
        b"dropped" => Some(Point::CopyDropped),
        b"renamed" => Some(Point::CopyRenamed),
        b"indexed" => Some(Point::CopyIndexed),
        b"sequenced" => Some(Point::CopySequenced),
        _ => None,
    }
}

/// `sqlite_base::open::open_committing_with`, with the functions registered before each step.
pub(crate) fn open_committing_with(
    path: &Path,
    durability: Durability,
    freed: Freed,
    migrations: &[Migration],
    steps: &Steps<'_>,
) -> Result<Connection, StoreError> {
    let prepare = |connection: &Connection, version: u32| {
        register(connection, path)?;
        (steps.prepare)(connection, version)
    };
    sqlite_base::open::open_committing_with(
        path,
        durability,
        freed,
        migrations,
        &Steps {
            prepare: &prepare,
            commit: steps.commit,
        },
    )
}

/// `sqlite_base::open::open_committing_within`, with the functions registered before each step.
pub(crate) fn open_committing_within(
    path: &Path,
    durability: Durability,
    freed: Freed,
    migrations: &[Migration],
    steps: &Steps<'_>,
    opened: Opened<'_>,
) -> Result<Connection, StoreError> {
    let prepare = |connection: &Connection, version: u32| {
        register(connection, path)?;
        (steps.prepare)(connection, version)
    };
    sqlite_base::open::open_committing_within(
        path,
        durability,
        freed,
        migrations,
        &Steps {
            prepare: &prepare,
            commit: steps.commit,
        },
        opened,
    )
}

/// `sqlite_base::open::open`, for the fixtures of the tests, with the functions registered before
/// each step.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "only the tests and their fixtures call it")
)]
pub(crate) fn open(
    path: &Path,
    durability: Durability,
    migrations: &[Migration],
) -> Result<Connection, StoreError> {
    open_committing_with(
        path,
        durability,
        Freed::Left,
        migrations,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
}
