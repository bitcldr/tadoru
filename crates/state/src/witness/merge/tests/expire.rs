//! The merge of the largest EXPIRE and of the quarantine rows (task 6a, ADR-195, ADR-177).

use super::*;
use crate::witness::{QuarantineRow, UNKNOWN_EXPIRE};

/// `row` with the EXPIRE `max_expire`.
fn expiring(row: WitnessRow, max_expire: Option<u32>) -> WitnessRow {
    WitnessRow { max_expire, ..row }
}

/// A quarantine row of `name` with the deadline `until`, the EXPIRE `max_expire` and the id of
/// 16 octets `command`.
fn deadline(name: &str, until: i64, max_expire: Option<u32>, command: u8) -> QuarantineRow {
    QuarantineRow {
        apex: apex(name),
        until,
        max_expire,
        command: [command; 16],
    }
}

/// Put `rows` into the quarantine of the file of `dir` by hand, in one transaction.
fn put_deadlines(dir: &tempfile::TempDir, rows: &[QuarantineRow]) {
    let mut connection = by_hand(dir);
    let transaction = connection.transaction().unwrap();
    for row in rows {
        transaction
            .execute(
                "INSERT INTO quarantine (apex, name, until, max_expire, command)
                 VALUES (?1, 'x.', ?2, ?3, ?4)",
                params![row.apex, row.until, row.max_expire, row.command.as_slice()],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

/// The quarantine rows of `store`.
fn deadlines(store: &SerialWitness) -> Vec<QuarantineRow> {
    store.read_all().unwrap().quarantine
}

/// The quarantine row of `name` in `store`, or `None`.
fn deadline_of(store: &SerialWitness, name: &str) -> Option<QuarantineRow> {
    deadlines(store)
        .into_iter()
        .find(|row| row.apex == apex(name))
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

/// The quarantine rows come in by the union of their apexes (ADR-195). For an apex on both sides
/// the later deadline and the larger EXPIRE stay, each from its own side, with the id of the
/// command whose deadline stays, the one of this node where the two are equal. A row of one side
/// alone stays or comes in as it is. A row whose deadline passed counts nowhere: a passed row of
/// the copy stays out, and a passed row of this node gives way to the row of the copy. A copy with
/// a lost history and a copy of another lineage give the same union. A second merge writes no
/// quarantine row: triggers that abort each write of the table stand before it. The controls: a
/// row of the copy one second before its deadline comes in, and a row of this node before its
/// deadline stays where the row of the copy passed.
#[test]
fn the_quarantine_rows_come_in_by_the_union_of_their_apexes() {
    for (lost, foreign) in [(false, false), (true, false), (false, true)] {
        union_of_each_case(lost, foreign);
    }
}

/// The merge of [`the_quarantine_rows_come_in_by_the_union_of_their_apexes`], from a copy with a
/// lost history where `lost` holds, and from a copy of another lineage where `foreign` holds.
fn union_of_each_case(lost: bool, foreign: bool) {
    let (dir, local) = store();
    let (copy_dir, copy) = if foreign { store() } else { copy_of(&local) };
    if lost {
        lose_history(&copy_dir);
    }
    put_deadlines(
        &dir,
        &[
            deadline("a.test", NOW + 100, Some(10), 1),
            deadline("b.test", NOW + 50, Some(900), 1),
            deadline("c.test", NOW + 100, None, 1),
            deadline("d.test", NOW + 100, Some(10), 1),
            deadline("h.test", NOW - 1, Some(10), 1),
            deadline("i.test", NOW, Some(10), 1),
            deadline("j.test", NOW + 100, Some(10), 1),
        ],
    );
    put_deadlines(
        &copy_dir,
        &[
            deadline("a.test", NOW + 50, Some(900), 2),
            deadline("b.test", NOW + 100, Some(10), 2),
            deadline("c.test", NOW + 100, Some(5), 2),
            deadline("e.test", NOW + 100, Some(7), 2),
            deadline("f.test", NOW, Some(7), 2),
            deadline("g.test", NOW + 1, Some(7), 2),
            deadline("h.test", NOW + 10, Some(7), 2),
            deadline("j.test", NOW, Some(UNKNOWN_EXPIRE), 2),
        ],
    );
    let first = merge(&local, &copy).unwrap();
    assert_eq!(
        (
            first.marked_lost,
            first.copy.lineage != local.file().unwrap().lineage
        ),
        (lost, foreign)
    );
    let merged = [
        deadline("a.test", NOW + 100, Some(900), 1),
        deadline("b.test", NOW + 100, Some(900), 2),
        deadline("c.test", NOW + 100, Some(5), 1),
        deadline("d.test", NOW + 100, Some(10), 1),
        deadline("e.test", NOW + 100, Some(7), 2),
        deadline("g.test", NOW + 1, Some(7), 2),
        deadline("h.test", NOW + 10, Some(7), 2),
        deadline("j.test", NOW + 100, Some(10), 1),
    ];
    assert_eq!(
        deadlines(&local),
        merged,
        "lost: {lost}, foreign: {foreign}"
    );
    assert_eq!(rows(&local), [], "a quarantine row makes no witness row");

    for (name, event) in [
        ("update", "UPDATE"),
        ("insert", "INSERT"),
        ("delete", "DELETE"),
    ] {
        by_hand(&dir)
            .execute_batch(&format!(
                "CREATE TRIGGER hold_{name} BEFORE {event} ON quarantine
                 BEGIN SELECT RAISE(ABORT, 'a second merge wrote a quarantine row'); END;"
            ))
            .unwrap();
    }
    merge(&local, &copy).unwrap();
    assert_eq!(deadlines(&local), merged);
}

/// An apex with a quarantine row and no witness row on one side: the witness row of the other
/// side merges by its own rules, and the quarantine row stays or comes in beside it. A reset with
/// no zone on the node of the archive left its quarantine row there, and a reset with no zone here
/// left one here. The control: the merge writes no quarantine row of its own, for an apex whose W
/// it raises with no quarantine row on either side.
#[test]
fn an_apex_with_a_quarantine_row_and_no_witness_row_on_one_side() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("x.test", 1, 5), served("w.test", 1, 5)]);
    put_deadlines(&dir, &[deadline("y.test", NOW + 100, Some(7), 1)]);
    hold(&copy, &[served("y.test", 3, 3), served("w.test", 1, 9)]);
    put_deadlines(&copy_dir, &[deadline("x.test", NOW + 100, Some(9), 2)]);
    let merge = merge(&local, &copy).unwrap();
    assert_eq!(kinds(&merge), [MergeKind::OneFirst, MergeKind::New]);
    assert_eq!(
        rows(&local),
        [
            served("w.test", 1, 9),
            served("x.test", 1, 5),
            served("y.test", 3, 3),
        ]
    );
    assert_eq!(
        deadlines(&local),
        [
            deadline("x.test", NOW + 100, Some(9), 2),
            deadline("y.test", NOW + 100, Some(7), 1),
        ]
    );
    assert_eq!(deadline_of(&local, "w.test"), None);
}
