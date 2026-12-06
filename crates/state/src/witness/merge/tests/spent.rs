//! The merge of the mark of a spent history. A mark of the local file never changes. A
//! mark of the copy comes only where the local row has none and the merged W is the last serial
//! from the F of the merged row: for a new apex, one F or two, an equal W and a copy ahead, with a
//! lost history or not.

use super::*;

/// `row` with the mark of a spent history at `at`.
fn spent(row: WitnessRow, at: i64) -> WitnessRow {
    WitnessRow {
        spent_at: Some(UnixSeconds::new(at)),
        ..row
    }
}

/// The last serial inside the bound from `first`.
fn last(first: u32) -> u32 {
    first.wrapping_add(HALF - 1)
}

/// Merge `copy` into `local`, and give the mark of each row of the preview, which must be the mark
/// that the merge then stores, in the order of the apex.
fn marks_of_merge(local: &SerialWitness, copy: &SerialWitness) -> Vec<Option<i64>> {
    let previewed: Vec<Option<i64>> = preview(local, copy)
        .unwrap()
        .rows
        .iter()
        .map(|row| row.spent.map(UnixSeconds::value))
        .collect();
    let merged = merge(local, copy).unwrap();
    let stored: Vec<Option<i64>> = rows(local)
        .iter()
        .map(|row| row.spent_at.map(UnixSeconds::value))
        .collect();
    assert_eq!(
        previewed, stored,
        "the preview shows the marks that the merge stores"
    );
    assert_eq!(
        merged
            .rows
            .iter()
            .map(|row| row.spent.map(UnixSeconds::value))
            .collect::<Vec<_>>(),
        stored
    );
    stored
}

/// A new apex, and one F: the mark of the copy comes where the merged W is the last serial, from
/// a copy ahead and at an equal W. The controls: a new apex whose copy mark sits on a row with room
/// brings none, and a row with no mark on either side stays with none.
#[test]
fn at_one_first_serial_the_mark_of_the_copy_comes_at_the_last_serial() {
    let (_dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[served("b.test", 10, 20), served("c.test", 10, last(10))],
    );
    hold(
        &copy,
        &[
            spent(served("a.test", 10, last(10)), NOW + 1),
            spent(served("b.test", 10, last(10)), NOW + 2),
            spent(served("c.test", 10, last(10)), NOW + 3),
            served("d.test", 10, 20),
            served("e.test", 10, 20),
        ],
    );
    // A mark on a row with room, which only a hand edit makes.
    by_hand(&copy_dir)
        .execute(
            "UPDATE witness SET spent_at = 9 WHERE apex = ?1",
            params![apex("e.test")],
        )
        .unwrap();
    assert_eq!(
        marks_of_merge(&local, &copy),
        [Some(NOW + 1), Some(NOW + 2), Some(NOW + 3), None, None]
    );
}

/// A mark of the local file never changes: at an equal W the local time stays against another
/// time of the copy, and a local mark on a row with room stays where the W of the copy wins. The
/// control: a local row with no mark at an equal W takes the mark of the copy.
#[test]
fn a_merge_never_changes_a_local_mark() {
    let (dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            spent(served("a.test", 10, last(10)), NOW),
            served("b.test", 10, 20),
            served("c.test", 10, last(10)),
        ],
    );
    by_hand(&dir)
        .execute(
            "UPDATE witness SET spent_at = 7 WHERE apex = ?1",
            params![apex("b.test")],
        )
        .unwrap();
    hold(
        &copy,
        &[
            spent(served("a.test", 10, last(10)), NOW - 100),
            served("b.test", 10, 30),
            spent(served("c.test", 10, last(10)), NOW - 100),
        ],
    );
    assert_eq!(
        marks_of_merge(&local, &copy),
        [Some(NOW), Some(7), Some(NOW - 100)]
    );
    assert_eq!(rows(&local)[1].serial, 30);
}

/// Across two F the row is fenced. The W of the copy that wins lies at its own last serial, so it
/// has room from the local F, and its mark does not come: the preview shows none, and the store
/// holds none. The control: the local W that wins keeps its own mark.
#[test]
fn across_two_first_serials_a_copy_mark_comes_only_at_the_last_serial() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            served("b.test", 10, 20),
            spent(served("c.test", 10, last(10)), NOW),
        ],
    );
    hold(
        &copy,
        &[
            spent(served("b.test", 9, last(9)), NOW + 2),
            spent(served("c.test", 5, last(5)), NOW + 3),
        ],
    );
    assert_eq!(marks_of_merge(&local, &copy), [None, Some(NOW)]);
    let merged: Vec<(u32, u32, WitnessState)> = rows(&local)
        .iter()
        .map(|row| (row.first.value(), row.serial.value(), row.state))
        .collect();
    assert_eq!(
        merged,
        [
            (10, last(9), WitnessState::Fenced),
            (10, last(10), WitnessState::Fenced),
        ]
    );
}

/// In a store with a lost history, each new row comes in fenced, and the same rule holds for its
/// mark: a copy row at the last serial brings it, and one with room brings none.
#[test]
fn a_lost_history_takes_the_mark_by_the_same_rule() {
    let (dir, local) = store();
    lose_history(&dir);
    let (copy_dir, copy) = copy_of(&local);
    hold(
        &copy,
        &[
            spent(served("a.test", 10, last(10)), NOW),
            served("b.test", 10, 20),
        ],
    );
    by_hand(&copy_dir)
        .execute(
            "UPDATE witness SET spent_at = 9 WHERE apex = ?1",
            params![apex("b.test")],
        )
        .unwrap();
    assert_eq!(marks_of_merge(&local, &copy), [Some(NOW), None]);
    assert!(
        rows(&local)
            .iter()
            .all(|row| row.state == WitnessState::Fenced)
    );
}

/// A copy from before migration 4 reads with no mark: the open of the copy brings it to this
/// build, and its rows come in with none.
#[test]
fn a_copy_from_before_the_mark_brings_none() {
    let (_dir, local) = store();
    let copy_dir = tempfile::tempdir().unwrap();
    {
        let hand = crate::state_file::testing::witness_part_at(
            &copy_dir.path().join(crate::state_file::WITNESS_ENTRY_NAME),
            3,
        )
        .unwrap();
        hand.execute(
            "UPDATE store SET lineage = ?1",
            params![local.file().unwrap().lineage.as_slice()],
        )
        .unwrap();
        hand.execute(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
               zone_id, served_at, max_expire)
             VALUES (?1, 'a.test.', 10, ?2, zeroblob(32), 1, 'served', NULL, 0, 604800)",
            params![apex("a.test"), last(10)],
        )
        .unwrap();
    }
    let opened = tempfile::tempdir().unwrap();
    let copy = SerialWitness::open_copy(
        &copy_dir.path().join(crate::state_file::WITNESS_ENTRY_NAME),
        opened.path(),
    )
    .unwrap();
    assert_eq!(marks_of_merge(&local, &copy), [None]);
}
