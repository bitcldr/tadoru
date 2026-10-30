//! The merge of the largest EXPIRE (task 6a, ADR-195).

use super::*;

/// `row` with the EXPIRE `max_expire`.
fn expiring(row: WitnessRow, max_expire: Option<u32>) -> WitnessRow {
    WitnessRow { max_expire, ..row }
}

/// Where the merge keeps the row of the witness, because its W is ahead or equal, or because two
/// first serials meet, the larger EXPIRE of the copy still comes in (R5AA-007). The zone and the
/// time of the row stay, as for every write that changes nothing that the row says. The controls:
/// a smaller EXPIRE of the copy, and none, leave the larger one of the witness, and a W of the copy
/// that is ahead takes the larger of the two as well.
#[test]
fn the_larger_expire_of_the_copy_comes_in_where_the_row_of_the_witness_stays() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            expiring(served("a.test", 10, 20), Some(100)),
            expiring(served("b.test", 10, 20), Some(100)),
            expiring(served("c.test", 10, 20), Some(5_000)),
            expiring(served("d.test", 10, 20), None),
            expiring(served("e.test", 10, 20), Some(300)),
            expiring(served("f.test", 10, 10), Some(5_000)),
            expiring(served("g.test", 10, 20), Some(100)),
            expiring(served("h.test", 0, 0), Some(100)),
        ],
    );
    let from_copy = |name: &str, first: u32, serial: u32, max_expire: Option<u32>| {
        of_zone(expiring(served(name, first, serial), max_expire), "copy")
    };
    hold(
        &copy,
        &[
            from_copy("a.test", 10, 10, Some(5_000)),
            from_copy("b.test", 10, 20, Some(5_000)),
            from_copy("c.test", 10, 10, Some(100)),
            from_copy("d.test", 10, 20, Some(300)),
            from_copy("e.test", 10, 20, None),
            from_copy("f.test", 10, 20, Some(100)),
            from_copy("g.test", 5, 15, Some(5_000)),
            from_copy("h.test", HALF, HALF, Some(5_000)),
        ],
    );
    let merge = merge(&local, &copy).unwrap();
    assert_eq!(
        kinds(&merge),
        [
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::TwoFirsts,
            MergeKind::TwoFirstsPastBound,
        ]
    );
    let fenced = |row: WitnessRow| WitnessRow {
        state: WitnessState::Fenced,
        ..row
    };
    assert_eq!(
        rows(&local),
        [
            expiring(served("a.test", 10, 20), Some(5_000)),
            expiring(served("b.test", 10, 20), Some(5_000)),
            expiring(served("c.test", 10, 20), Some(5_000)),
            expiring(served("d.test", 10, 20), Some(300)),
            expiring(served("e.test", 10, 20), Some(300)),
            from_copy("f.test", 10, 20, Some(5_000)),
            fenced(expiring(served("g.test", 10, 20), Some(5_000))),
            fenced(expiring(served("h.test", 0, 0), Some(5_000))),
        ]
    );
}

/// A larger EXPIRE alone is no change of what a row says, so it fences no row in a witness with a
/// lost history, nor from a copy of another lineage: the row keeps its state and takes the EXPIRE
/// (RSA-005, SWC-002). No rule of task 6 changes. The control: a W of the copy that is ahead
/// changes the row, and fences it there.
#[test]
fn a_larger_expire_alone_fences_no_row() {
    for (lost, foreign) in [(true, false), (false, true)] {
        let (dir, local) = store();
        let (_copy_dir, copy) = if foreign { store() } else { copy_of(&local) };
        hold(
            &local,
            &[
                expiring(served("a.test", 1, 5), Some(100)),
                expiring(served("b.test", 1, 5), Some(100)),
            ],
        );
        if lost {
            lose_history(&dir);
        }
        hold(
            &copy,
            &[
                expiring(served("a.test", 1, 5), Some(5_000)),
                expiring(served("b.test", 1, 9), Some(5_000)),
            ],
        );
        let merge = merge(&local, &copy).unwrap();
        assert_eq!(merge.rows[0].merged, merge.rows[0].archive, "{merge:?}");
        assert_eq!(
            rows(&local),
            [
                expiring(served("a.test", 1, 5), Some(5_000)),
                expiring(row("b.test", 1, 9, 1, WitnessState::Fenced), Some(5_000)),
            ],
            "lost: {lost}, foreign: {foreign}"
        );
    }
}
