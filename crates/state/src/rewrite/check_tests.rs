//! The tests of the check of a copy against its source, on a connection
//! with the source as `main` and the copy attached as `out`, as the hold has them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;

use super::Spec;
use super::check::check;
use super::fixture::{FILE, SPEC, fixture};

/// The plain store as `main`, and a copy of it by `VACUUM INTO` as `out`, changed by `change`.
fn checked(spec: &Spec, change: &str) -> Result<(), String> {
    let (dir, path) = fixture("NONE", 4096, true);
    let copy = dir.path().join(format!("{FILE}.copy"));
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("PRAGMA auto_vacuum = INCREMENTAL")
        .unwrap();
    connection
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    connection
        .execute("ATTACH ?1 AS out", [copy.to_str().unwrap()])
        .unwrap();
    connection.execute_batch(change).unwrap();
    check(&connection, spec)
}

/// A copy that holds what its source holds passes.
#[test]
fn a_copy_of_the_same_rows_passes() {
    assert_eq!(checked(&SPEC, ""), Ok(()));
}

/// Two entries of the copy that swap their values keep every rowid and the count, and fail. So does
/// a change of a value in a table without rowid, and a row that is missing. Break: compare the sets
/// of rowids, or the counts.
#[test]
fn a_copy_with_other_rows_fails() {
    for (change, words) in [
        (
            "UPDATE out.things SET name = CASE rowid
                WHEN 1 THEN (SELECT name FROM out.things WHERE rowid = 4)
                ELSE (SELECT name FROM out.things WHERE rowid = 1) END
              WHERE rowid IN (1, 4)",
            "a row of things differs",
        ),
        (
            "UPDATE out.keyed SET v = 'LIVE-value-xxxx' WHERE k = 'LIVE-key-0000'",
            "a row of keyed differs",
        ),
        (
            "DELETE FROM out.counted WHERE id = (SELECT MAX(id) FROM out.counted)",
            "the count of the rows of counted differs",
        ),
    ] {
        let found = checked(&SPEC, change);
        assert!(
            found.as_ref().is_err_and(|problem| problem.contains(words)),
            "{change}: {found:?}"
        );
    }
}

/// A copy with another header or another schema fails, whatever its rows. Break: leave that value
/// out of the check.
#[test]
fn a_copy_with_another_header_or_schema_fails() {
    for (change, words) in [
        ("PRAGMA out.user_version = 8", "user_version"),
        ("PRAGMA out.application_id = 9", "application_id"),
        (
            "CREATE INDEX out.extra ON things (payload)",
            "its schema differs",
        ),
    ] {
        let found = checked(&SPEC, change);
        assert!(
            found.as_ref().is_err_and(|problem| problem.contains(words)),
            "{change}: {found:?}"
        );
    }
}
