//! The values of a change: who has them, and when they go.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{ChangeOrigin, CommandId, UnixSeconds};

use super::MAX_VALUES_BYTES;
use crate::control::{CommandState, ControlStore};

const NOW: UnixSeconds = UnixSeconds::new(1_000);

/// A ledger with the change `web:1`, at `received`.
fn store() -> (tempfile::TempDir, ControlStore, CommandId) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let id = CommandId::new("web:1").unwrap();
    let by = crate::control::tests::tester();
    store
        .record(&id, &ChangeOrigin::Filesystem, by, "a change", NOW)
        .unwrap();
    (dir, store, id)
}

/// How many rows the table has, whatever the reader shows.
fn rows(store: &ControlStore) -> i64 {
    store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM command_values", [], |row| row.get(0))
        .unwrap()
}

/// The values show once the change applied and never before. Break: read them with no look at the
/// state.
#[test]
fn the_values_show_for_a_change_that_applied() {
    let (_dir, store, id) = store();
    store.set_values(&id, "{\"é\": 1}").unwrap();
    assert_eq!(store.values_of(&id).unwrap(), None, "received");
    store.stage(&id, b"a generation").unwrap();
    assert_eq!(store.values_of(&id).unwrap(), None, "staged");
    store
        .set_state(&id, CommandState::Activated, None, NOW)
        .unwrap();
    assert_eq!(store.values_of(&id).unwrap().unwrap(), "{\"é\": 1}");
}

/// They are written once, from `received`, for a command that is there. Break: write them over, or
/// at any state.
#[test]
fn the_values_are_written_once_and_before_the_stage() {
    let (_dir, store, id) = store();
    assert!(
        store
            .set_values(&CommandId::new("web:2").unwrap(), "{}")
            .is_err()
    );
    store.set_values(&id, "one").unwrap();
    assert!(store.set_values(&id, "two").is_err());
    store.stage(&id, b"a generation").unwrap();
    store
        .set_state(&id, CommandState::Activated, None, NOW)
        .unwrap();
    assert_eq!(store.values_of(&id).unwrap().as_deref(), Some("one"));

    let (_dir, store, id) = self::store();
    store.stage(&id, b"a generation").unwrap();
    assert!(store.set_values(&id, "late").is_err());
    assert_eq!(rows(&store), 0);
}

/// A change that failed leaves no value on the disk, from `received` and from `staged`. Break: hide
/// them in the reader alone.
#[test]
fn a_change_that_failed_leaves_no_values() {
    for staged in [false, true] {
        let (_dir, store, id) = store();
        store.set_values(&id, "{}").unwrap();
        if staged {
            store.stage(&id, b"a generation").unwrap();
        }
        assert_eq!(rows(&store), 1);
        store
            .set_state(&id, CommandState::Failed, Some("no"), NOW)
            .unwrap();
        assert_eq!(rows(&store), 0, "staged: {staged}");
    }
}

/// The values go with their command, come back with a delete that is rolled back, and never stand
/// without one. Break: leave the reference out.
#[test]
fn the_values_go_with_their_command() {
    let (_dir, store, id) = store();
    store.set_values(&id, "{}").unwrap();
    store.stage(&id, b"a generation").unwrap();
    store
        .set_state(&id, CommandState::Activated, None, NOW)
        .unwrap();
    let gone = "DELETE FROM commands WHERE id = 'web:1'";
    let connection = store.lock_for_tests();
    connection
        .execute_batch(&format!("BEGIN; {gone}; ROLLBACK;"))
        .unwrap();
    drop(connection);
    assert_eq!(rows(&store), 1);
    store.lock_for_tests().execute_batch(gone).unwrap();
    assert_eq!(rows(&store), 0);
    let alone = store.lock_for_tests().execute(
        "INSERT INTO command_values (command, content) VALUES ('web:9', '{}')",
        [],
    );
    assert!(alone.is_err());
}

/// The bound counts bytes. Break: count characters.
#[test]
fn the_bound_counts_bytes() {
    let (_dir, store, id) = store();
    assert!(
        store
            .set_values(&id, &"é".repeat(MAX_VALUES_BYTES / 2 + 1))
            .is_err()
    );
    store
        .set_values(&id, &"é".repeat(MAX_VALUES_BYTES / 2))
        .unwrap();
}
