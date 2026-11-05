//! What a delete of `auth.sqlite` leaves in the file, its write-ahead log and a backup of it
//! (ADR-328).

use super::*;

/// The store asks SQLite to zero the cells that a delete drops and the pages that it frees: `ON`,
/// which reads back as 1. Break: open it with `FAST`.
#[test]
fn the_store_zeroes_what_a_delete_frees() {
    let dir = tempfile::tempdir().unwrap();
    let store = AuthStore::open(dir.path()).unwrap();
    let set: i64 = store
        .locked()
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(set, 1);
}
