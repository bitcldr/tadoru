//! The cell of the deadline of a copy, which the zone of the copy answers by: each copy has its
//! own, the set and the book share it, a check moves it with no publish, and a new copy, a failed
//! load, a revision and a start each keep the cell of the copy that they leave or keep.

use std::time::SystemTime;

use zone::copy::CopyDeadline;
use zone_store::secondary_copies::Checked;

use super::copies::*;
use super::*;
use crate::command::copies::hooks::{self, Step};
use crate::command::copies::{CheckDone, CopyExpired, LoadRefused};

/// The cell of the zone `copy-test` that `snapshot` serves.
fn cell_in(snapshot: &settings::live::Snapshot) -> Option<CopyDeadline> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &copy_id())
        .and_then(|zone| zone.copy_deadline().cloned())
}

/// The cell of the deadline of the copy of the book.
fn book_cell(manager: &ConfigManager) -> CopyDeadline {
    manager
        .zones()
        .held_copy(&copy_id())
        .unwrap()
        .deadline()
        .clone()
}

/// A week after `now`, the deadline of a load or a check at `now`.
fn a_week_after(now: i64) -> SystemTime {
    at(now + i64::from(WEEK))
}

/// A reader that still holds the set of the copy v1 reads the deadline of v1 after v2 loads, and
/// the set of v2 reads the deadline of v2, through a cell of its own that the book shares. The
/// control: before the load of v2, the set and the book share the cell of v1. Break: the book
/// keeps the cell of the copy before for the new copy, and v1 reads the deadline of v2.
#[test]
fn a_new_copy_brings_a_cell_of_its_own() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let held_v1 = live.snapshot();
    let v1 = cell_in(&held_v1).unwrap();
    assert_eq!(v1, book_cell(&manager));
    assert_eq!(v1.at(), a_week_after(NOW + 200));

    load(&manager, copy_of(6, ""), NOW + 300).unwrap();
    let v2 = cell_in(&live.snapshot()).unwrap();
    assert_eq!(v2.at(), a_week_after(NOW + 300));
    assert_eq!(v2, book_cell(&manager));
    assert_ne!(v1, v2);
    assert_eq!(cell_in(&held_v1).unwrap().at(), a_week_after(NOW + 200));
}

/// A check that works moves the cell that the zone in force answers by, and publishes nothing: the
/// set in force before the check holds the very zone, which reads the new deadline. The book holds
/// the same cell. Break: a check that moves a cell of the book alone.
#[test]
fn a_check_moves_the_cell_that_the_set_reads() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let before = live.snapshot();
    let checked = manager.zones().checked(
        &copy_id(),
        &Checked::new(
            Serial::new(5),
            at(NOW + 400),
            a_week_after(NOW + 400),
            primary(),
        ),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(checked, Ok(CheckDone::Checked)), "{checked:?}");
    assert!(Arc::ptr_eq(&before.zones, &live.snapshot().zones));
    assert_eq!(cell_in(&before).unwrap().at(), a_week_after(NOW + 400));
    assert_eq!(cell_in(&before).unwrap(), book_cell(&manager));
}

/// A load that fails at the source, the check or the row leaves the copy before serving, with its
/// cell at its own deadline, which the book shares. Break: the deadline of the new copy set on the
/// cell of the copy before ahead of the writes.
#[test]
fn a_failed_load_keeps_the_cell_of_the_copy_before() {
    let mut steps = vec![Step::Source, Step::Check];
    if cfg!(debug_assertions) {
        steps.push(Step::Row);
    }
    for step in steps {
        let (_dir, manager, live) = secondary();
        load(&manager, copy_of(5, ""), NOW + 200).unwrap();
        let v1 = cell_in(&live.snapshot()).unwrap();
        match step {
            Step::Source | Step::Check => hooks::fail_next_load_at(step),
            Step::Row => fail_next_row(&manager),
        }
        let failed = load(&manager, copy_of(6, ""), NOW + 300);
        assert!(
            matches!(
                failed,
                Err(LoadRefused::Source(_) | LoadRefused::Check(_) | LoadRefused::Row(_))
            ),
            "{step:?}: {failed:?}"
        );
        let served = cell_in(&live.snapshot()).unwrap();
        assert_eq!(served, v1, "{step:?}");
        assert_eq!(served.at(), a_week_after(NOW + 200), "{step:?}");
        assert_eq!(served, book_cell(&manager), "{step:?}");
    }
}

/// A revision that keeps the copy, one that changes a value of `zone.toml` included, gives the set
/// the zone with the cell of the copy, and a start gives the set and the book one cell at the
/// deadline on the disk. Break: a start that makes the cell of the book after the set took the
/// zone, which then carries none.
#[test]
fn a_revision_and_a_start_keep_one_cell() {
    let (dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let loaded = cell_in(&live.snapshot()).unwrap();
    generation(
        &manager,
        "query-from",
        meta_with(
            "name = \"copy.test\"\nprimaries = [\"192.0.2.53\"]\nquery_from = [\"192.0.2.0/24\"]\n",
        ),
        NOW + 270,
    );
    assert_eq!(cell_in(&live.snapshot()), Some(loaded.clone()));
    assert_eq!(book_cell(&manager), loaded);
    drop(manager);
    drop(live);
    let (manager, live) = start(&dir, NOW + 500);
    let started = cell_in(&live.snapshot()).unwrap();
    assert_eq!(started, book_cell(&manager));
    assert_eq!(started.at(), a_week_after(NOW + 200));
}

/// A copy that expired and serves again after a check answers by the cell of the book, which the
/// check moved. Break: the zone that serves again taken with no cell.
#[test]
fn a_copy_that_serves_again_answers_by_the_cell_of_the_book() {
    let (_dir, manager, live) = secondary();
    load(&manager, copy_of(5, ""), NOW + 200).unwrap();
    let deadline = book_cell(&manager).at();
    assert_eq!(
        manager.zones().expire_copy(&copy_id(), deadline),
        CopyExpired::Stopped
    );
    assert_eq!(cell_in(&live.snapshot()), None);
    let checked = manager.zones().checked(
        &copy_id(),
        &Checked::new(
            Serial::new(5),
            at(NOW + 400),
            a_week_after(NOW + 400),
            primary(),
        ),
        UnixSeconds::new(NOW + 400),
    );
    assert!(matches!(checked, Ok(CheckDone::ServesAgain)), "{checked:?}");
    let served = cell_in(&live.snapshot()).unwrap();
    assert_eq!(served, book_cell(&manager));
    assert_eq!(served.at(), a_week_after(NOW + 400));
}
