#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use super::super::ControlStore;
use super::CatalogMarks;

fn catalog(zone: &str) -> ChangeOrigin {
    ChangeOrigin::Catalog {
        zone: zone.to_string(),
    }
}

/// Record the command `id` of `origin` at `at`, and give its revision.
fn record(store: &ControlStore, id: &str, origin: &ChangeOrigin, at: i64) -> u64 {
    let id = CommandId::new(id).unwrap();
    match store
        .record(
            &id,
            origin,
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(at),
        )
        .unwrap()
    {
        crate::Outcome::Recorded(revision) => revision.value(),
        crate::Outcome::AlreadyRecorded(_) => panic!("recorded twice"),
    }
}

fn stage(store: &ControlStore, id: &str) {
    store
        .stage(&CommandId::new(id).unwrap(), b"staged")
        .unwrap();
}

fn finish(store: &ControlStore, id: &str, state: CommandState, problem: Option<&str>, at: i64) {
    store
        .set_state(
            &CommandId::new(id).unwrap(),
            state,
            problem,
            UnixSeconds::new(at),
        )
        .unwrap();
}

fn revisions(rows: &[crate::Recorded]) -> Vec<u64> {
    rows.iter()
        .filter_map(|row| row.revision.map(Revision::value))
        .collect()
}

/// The marks of the rows of the recovery in these tests.
const MARKS: CatalogMarks<'static> = CatalogMarks {
    recovered: "recovered",
    overtaken: "overtaken",
    settled: "settled",
};

/// The read of the syncs since a moment keeps the activated rows finished since then, every
/// staged row, every row that the recovery finished and that no stamp settled, whatever its time,
/// and the settled overtaken rows since then. It leaves out an older activated row, an older
/// settled row, a row failed for another reason, and a row of another origin. Breaks: a staged row
/// filtered by its time; a row of the recovery filtered by its time; the settled problem not read.
#[test]
fn the_rows_of_a_window_are_those_whose_sync_can_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let x = catalog("catalog-x");
    let old = record(&store, "old", &x, 10);
    stage(&store, "old");
    finish(&store, "old", CommandState::Activated, None, 20);
    let fresh = record(&store, "fresh", &x, 100);
    stage(&store, "fresh");
    finish(&store, "fresh", CommandState::Activated, None, 110);
    let staged = record(&store, "staged", &x, 5);
    stage(&store, "staged");
    let overtaken = record(&store, "overtaken", &x, 30);
    stage(&store, "overtaken");
    finish(
        &store,
        "overtaken",
        CommandState::Failed,
        Some(MARKS.overtaken),
        20,
    );
    let recovered = record(&store, "recovered", &x, 31);
    stage(&store, "recovered");
    finish(
        &store,
        "recovered",
        CommandState::Activated,
        Some(MARKS.recovered),
        20,
    );
    let settled = record(&store, "settled", &x, 32);
    stage(&store, "settled");
    finish(
        &store,
        "settled",
        CommandState::Failed,
        Some(MARKS.settled),
        120,
    );
    let settled_old = record(&store, "settled-old", &x, 33);
    stage(&store, "settled-old");
    finish(
        &store,
        "settled-old",
        CommandState::Failed,
        Some(MARKS.settled),
        20,
    );
    let refused = record(&store, "refused", &x, 130);
    finish(
        &store,
        "refused",
        CommandState::Failed,
        Some("a check refused it"),
        131,
    );
    let operator = record(
        &store,
        "operator",
        &ChangeOrigin::Api {
            user: String::from("admin"),
        },
        140,
    );
    stage(&store, "operator");
    finish(&store, "operator", CommandState::Activated, None, 141);

    let rows = store
        .catalog_rows(UnixSeconds::new(100), MARKS, None, 100)
        .unwrap();
    assert_eq!(
        revisions(&rows),
        [settled, recovered, overtaken, staged, fresh]
    );
    for left in [old, settled_old, refused, operator] {
        assert!(!revisions(&rows).contains(&left), "{left}");
    }

    // A page below a revision, and a page of one row.
    let below = store
        .catalog_rows(UnixSeconds::new(100), MARKS, Some(Revision::new(staged)), 1)
        .unwrap();
    assert_eq!(revisions(&below), [fresh]);
}

/// The stamp of the rows of the recovery: an activated row loses its mark and takes the stamp,
/// an overtaken row takes the settled mark and the stamp, and from then on each counts by its
/// stamp. A stamp touches no other row. Breaks: a stamp that leaves a row with no time; a stamp of
/// a row that the recovery did not finish.
#[test]
fn a_stamp_times_the_rows_of_the_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let x = catalog("catalog-x");
    let recovered = record(&store, "recovered", &x, 1);
    stage(&store, "recovered");
    finish(
        &store,
        "recovered",
        CommandState::Activated,
        Some(MARKS.recovered),
        2,
    );
    let overtaken = record(&store, "overtaken", &x, 3);
    stage(&store, "overtaken");
    finish(
        &store,
        "overtaken",
        CommandState::Failed,
        Some(MARKS.overtaken),
        4,
    );
    let live = record(&store, "live", &x, 5);
    stage(&store, "live");
    finish(&store, "live", CommandState::Activated, None, 6);
    let stamped = store
        .settle_catalog_rows(UnixSeconds::new(500), MARKS)
        .unwrap();
    assert_eq!(stamped, 2);
    let rows = store
        .catalog_rows(UnixSeconds::new(500), MARKS, None, 100)
        .unwrap();
    assert_eq!(revisions(&rows), [overtaken, recovered]);
    let problems: Vec<Option<String>> = rows.iter().map(|row| row.problem.clone()).collect();
    assert_eq!(problems, [Some(String::from(MARKS.settled)), None]);
    let later = store
        .catalog_rows(UnixSeconds::new(501), MARKS, None, 100)
        .unwrap();
    assert!(revisions(&later).is_empty(), "{:?}", revisions(&later));
    assert!(!revisions(&rows).contains(&live));
    assert_eq!(
        store
            .settle_catalog_rows(UnixSeconds::new(900), MARKS)
            .unwrap(),
        0
    );
}

/// The read above a revision takes every row of origin `catalog` above it, in any state and at
/// any time, oldest first, in pages. Break: the read filtered by state.
#[test]
fn the_rows_after_a_revision_are_every_catalog_row_above_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    assert_eq!(store.newest_revision().unwrap(), None);
    let x = catalog("catalog-x");
    let first = record(&store, "first", &x, 10);
    let second = record(&store, "second", &x, 1);
    finish(
        &store,
        "second",
        CommandState::Failed,
        Some("a check refused it"),
        2,
    );
    let third = record(&store, "third", &x, 3);
    stage(&store, "third");
    let operator = record(
        &store,
        "operator",
        &ChangeOrigin::Api {
            user: String::from("admin"),
        },
        4,
    );
    let rows = store.catalog_rows_after(Revision::new(first), 100).unwrap();
    assert_eq!(revisions(&rows), [second, third]);
    let page = store.catalog_rows_after(Revision::new(first), 1).unwrap();
    assert_eq!(revisions(&page), [second]);
    assert_eq!(
        store.newest_revision().unwrap(),
        Some(Revision::new(operator))
    );
}
