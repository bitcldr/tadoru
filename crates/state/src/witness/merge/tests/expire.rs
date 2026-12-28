//! The merge of the largest EXPIRE and of the quarantine rows.

use super::*;
use crate::witness::{MAX_QUARANTINE_ROWS, OldSerials, QuarantineRow, UNKNOWN_EXPIRE};
use dns_proto::Serial;
use std::collections::BTreeMap;

/// `row` with the EXPIRE `max_expire`.
fn expiring(row: WitnessRow, max_expire: Option<u32>) -> WitnessRow {
    WitnessRow { max_expire, ..row }
}

/// A quarantine row of `name` with the deadline `until`, the EXPIRE `max_expire` and the id of
/// 16 octets `command`.
fn deadline(name: &str, until: i64, max_expire: Option<u32>, command: u8) -> QuarantineRow {
    QuarantineRow {
        apex: apex(name),
        until: UnixSeconds::new(until),
        max_expire,
        command: [command; 16],
        old: OldSerials::EVERY,
    }
}

/// Put `rows` into the quarantine of the file of `dir` by hand, in one transaction.
fn put_deadlines(dir: &tempfile::TempDir, rows: &[QuarantineRow]) {
    let mut connection = by_hand(dir);
    let transaction = connection.transaction().unwrap();
    for row in rows {
        transaction
            .execute(
                "INSERT INTO quarantine (apex, name, until, max_expire, command, old_first,
                   old_last)
                 VALUES (?1, 'x.', ?2, ?3, ?4, ?5, ?6)",
                params![
                    row.apex,
                    row.until.value(),
                    row.max_expire,
                    row.command.as_slice(),
                    row.old.first().value(),
                    row.old.last().value()
                ],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

/// Fill the quarantine of the file of `dir` by hand with `rows` rows of the apexes `z000001.` on,
/// each with the deadline `until`.
fn fill_deadlines(dir: &tempfile::TempDir, rows: usize, until: i64) {
    by_hand(dir)
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO quarantine (apex, name, until, max_expire, command)
             SELECT CAST(x'07' || CAST(printf('z%06d', i) AS BLOB) || x'00' AS BLOB),
               printf('z%06d.', i), ?2, NULL, zeroblob(16) FROM n",
            params![i64::try_from(rows).unwrap(), until],
        )
        .unwrap();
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
/// first serials meet, the larger EXPIRE of the copy still comes in. The zone and the time of the
/// row stay, as for every write that changes nothing that the row says. The controls: a smaller
/// EXPIRE of the copy, and none, leave the larger one of the witness, and a W of the copy that is
/// ahead takes the larger of the two as well.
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
/// lost history, nor from a copy of another lineage: the row keeps its state and takes the EXPIRE.
/// No other rule of the merge changes. The control: a W of the copy that is ahead changes the row,
/// and fences it there.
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

/// The quarantine rows come in by the union of their apexes. For an apex on both sides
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

/// A union of the quarantine rows past their own limit fails before any change, and names the
/// union and the limit. An apex on both sides counts once. The control: once one row of
/// this node has passed its deadline, the same merge lands, because a passed row counts on neither
/// side: the passed row of this node goes, and the passed row of the copy stays out.
#[test]
fn a_union_of_the_quarantine_past_its_limit_fails_before_any_change() {
    if !crate::witness::tests::alone(
        "witness::merge::tests::expire::a_union_of_the_quarantine_past_its_limit_fails_before_any_change",
    ) {
        return;
    }
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    fill_deadlines(&dir, MAX_QUARANTINE_ROWS, NOW + 1_000);
    hold(&copy, &[served("w.test", 1, 1)]);
    put_deadlines(
        &copy_dir,
        &[
            deadline("z000001", NOW + 2_000, Some(9), 2),
            deadline("new.test", NOW + 100, Some(9), 2),
            deadline("old.test", NOW, Some(9), 2),
        ],
    );
    let before = deadlines(&local);
    match merge(&local, &copy) {
        Err(
            error @ StoreError::QuarantineUnionFull {
                rows,
                limit,
                earliest,
            },
        ) => {
            assert_eq!(
                (rows, limit, earliest),
                (MAX_QUARANTINE_ROWS + 1, MAX_QUARANTINE_ROWS, NOW + 100)
            );
            assert_eq!(
                error.to_string(),
                "a restore would leave 100001 apexes in the quarantine of the serial witness, \
                 past its limit of 100000, and merges nothing. A quarantine row of an apex with \
                 no zone goes once its deadline passes, and the first one goes at 1793188900 \
                 seconds since 1970: restore again after it, or restore another archive"
            );
        }
        other => panic!("not full: {other:?}"),
    }
    assert_eq!(deadlines(&local), before);
    assert_eq!(rows(&local), []);
    assert!(matches!(
        preview(&local, &copy),
        Err(StoreError::QuarantineUnionFull { .. })
    ));

    by_hand(&dir)
        .execute(
            "UPDATE quarantine SET until = ?1 WHERE apex = ?2",
            params![NOW, apex("z000002")],
        )
        .unwrap();
    merge(&local, &copy).unwrap();
    let after = deadlines(&local);
    assert_eq!(after.len(), MAX_QUARANTINE_ROWS);
    assert_eq!(deadline_of(&local, "z000002"), None);
    assert_eq!(deadline_of(&local, "old.test"), None);
    assert_eq!(
        deadline_of(&local, "new.test"),
        Some(deadline("new.test", NOW + 100, Some(9), 2))
    );
    assert_eq!(
        deadline_of(&local, "z000001"),
        Some(deadline("z000001", NOW + 2_000, Some(9), 2))
    );
    assert_eq!(rows(&local), [served("w.test", 1, 1)]);
}

/// The union of the quarantine rows lies in the transaction of the merge: the preview gives the
/// answer of the merge and leaves every quarantine row as it was, the passed one included, and a
/// merge that fails later, through the seam or through an id with two fingerprints, writes none.
/// The control: the next merge writes them.
#[test]
fn a_preview_or_a_failed_merge_leaves_the_quarantine_as_it_was() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&copy, &[served("a.test", 1, 1)]);
    put_deadlines(
        &dir,
        &[
            deadline("a.test", NOW + 50, Some(10), 1),
            deadline("b.test", NOW, Some(10), 1),
        ],
    );
    put_deadlines(
        &copy_dir,
        &[
            deadline("a.test", NOW + 100, Some(20), 2),
            deadline("c.test", NOW + 100, Some(20), 2),
        ],
    );
    let before = deadlines(&local);
    let preview = preview(&local, &copy).unwrap();
    assert_eq!(deadlines(&local), before);

    local.fail_next_write();
    let failed = merge(&local, &copy);
    assert!(
        matches!(&failed, Err(StoreError::Failed { problem, .. }) if problem.contains("seam")),
        "{failed:?}"
    );
    assert_eq!(deadlines(&local), before);

    entry(
        &dir,
        0x77,
        plain(1),
        NOW - DAY,
        ("applied", Some(NOW - DAY)),
    );
    entry(
        &copy_dir,
        0x77,
        plain(2),
        NOW - DAY,
        ("applied", Some(NOW - DAY)),
    );
    assert!(matches!(
        merge(&local, &copy),
        Err(StoreError::WitnessCommandConflict { .. })
    ));
    assert_eq!(deadlines(&local), before);

    by_hand(&copy_dir)
        .execute("DELETE FROM applied", [])
        .unwrap();
    assert_eq!(merge(&local, &copy).unwrap(), preview);
    assert_eq!(
        deadlines(&local),
        [
            deadline("a.test", NOW + 100, Some(20), 2),
            deadline("c.test", NOW + 100, Some(20), 2),
        ]
    );
}

/// The deadlines of the property test, around the time of the merge and far from it.
const UNTILS: [i64; 7] = [
    NOW - 1_000,
    NOW - 1,
    NOW,
    NOW + 1,
    NOW + 1_000,
    NOW + 1_000_000,
    NOW + u32::MAX as i64,
];

/// The EXPIRE values of the property test, the edges of the field included.
const EXPIRES: [Option<u32>; 5] = [None, Some(0), Some(1), Some(604_800), Some(u32::MAX)];

/// Over seeded apexes with a quarantine row on one side, on both or on neither, each before its
/// deadline or past it, the union keeps no passed row and no row that no side holds before its
/// deadline. A row that stays holds the latest deadline and the largest EXPIRE of the rows before
/// their deadline, and the id of the command of a row with that deadline, the one of this node
/// where both hold it. The loop counts the apexes with a row on both sides that each side wins,
/// and those that a passed row leaves with none, so the sample reaches each case.
#[test]
fn every_union_keeps_the_later_deadline_and_the_larger_expire() {
    let mut seeded = Seeded(0x7ad0_2026_1029_006a);
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    let mut cases = Vec::new();
    let (mut locals, mut archived) = (Vec::new(), Vec::new());
    for at in 0..4_000 {
        let name = format!("q{at}.test");
        let mut side = |command: u8| {
            (!seeded.next().is_multiple_of(4))
                .then(|| deadline(&name, seeded.pick(&UNTILS), seeded.pick(&EXPIRES), command))
        };
        let (here, there) = (side(1), side(2));
        locals.extend(here.clone());
        archived.extend(there.clone());
        cases.push((name, here, there));
    }
    put_deadlines(&dir, &locals);
    put_deadlines(&copy_dir, &archived);
    merge(&local, &copy).unwrap();

    // One read of the store after the merge, not one for each of the apexes.
    let mut after: BTreeMap<Vec<u8>, QuarantineRow> = BTreeMap::new();
    for row in deadlines(&local) {
        assert_eq!(after.insert(row.apex.clone(), row), None);
    }
    let mut met = [0_usize; 3];
    for (name, here, there) in cases {
        let found = after.remove(&apex(&name));
        let case = format!("{here:?} {there:?} -> {found:?}");
        let standing: Vec<&QuarantineRow> = [here.as_ref(), there.as_ref()]
            .into_iter()
            .flatten()
            .filter(|row| row.until > UnixSeconds::new(NOW))
            .collect();
        let Some(found) = found else {
            assert_eq!(standing, Vec::<&QuarantineRow>::new(), "{case}");
            if here.is_some() || there.is_some() {
                met[2] += 1;
            }
            continue;
        };
        assert!(found.until > UnixSeconds::new(NOW), "{case}");
        assert!(
            standing.iter().all(|row| row.until <= found.until),
            "{case}"
        );
        assert!(
            standing
                .iter()
                .all(|row| row.max_expire <= found.max_expire),
            "{case}"
        );
        assert!(
            standing.iter().any(|row| row.until == found.until),
            "{case}"
        );
        assert!(
            standing
                .iter()
                .any(|row| row.max_expire == found.max_expire),
            "{case}"
        );
        let winner = standing
            .iter()
            .find(|row| row.until == found.until)
            .unwrap();
        assert_eq!(found.command, winner.command, "{case}");
        if standing.len() == 2 {
            met[usize::from(found.command[0] - 1)] += 1;
        }
    }
    assert_eq!(after, BTreeMap::new());
    assert!(met.iter().all(|&count| count > 100), "{met:?}");
}

/// Write `writes` as one audited command at `now` into `store`, with the intent that the store
/// gives for them, settle its entry, and give its id.
fn command_at(store: &SerialWitness, writes: &[WitnessWrite], now: i64) -> [u8; 16] {
    let kind = writes[0].command_kind().unwrap();
    let file = store.file().unwrap();
    let command = AppliedCommand {
        command: crate::witness::new_command_id(),
        kind,
        lineage: file.lineage,
        history_lost: file.history_lost,
        fingerprint: store
            .intent_of(kind, writes, UnixSeconds::new(now))
            .unwrap()
            .fingerprint(),
    };
    store
        .record_command(&command, writes, UnixSeconds::new(now))
        .unwrap();
    store
        .settle_applied(
            command.command,
            AppliedState::Applied,
            UnixSeconds::new(now),
        )
        .unwrap();
    command.command
}

/// A quarantine row of the copy whose deadline lies past the time of the merge plus 2^32 - 1
/// seconds, which no write makes, is damage of the copy. The merge and its preview refuse it,
/// name the apex, the deadline and the bound, and change nothing: no witness row, no quarantine
/// row, no entry of `applied` and no mark of a lost history. The control: a deadline at the bound
/// itself comes in, with the rest of the merge.
#[test]
fn a_quarantine_row_of_the_copy_past_the_latest_deadline_fails_the_merge() {
    let latest = NOW + i64::from(u32::MAX);
    for (until, refused) in [(latest + 1, true), (i64::MAX, true), (latest, false)] {
        let (dir, local) = store();
        let (copy_dir, copy) = copy_of(&local);
        hold(&local, &[served("a.test", 1, 5)]);
        hold(&copy, &[served("a.test", 1, 9)]);
        lose_history(&copy_dir);
        busy(&dir, &copy_dir);
        put_deadlines(&dir, &[deadline("b.test", NOW + 100, Some(10), 1)]);
        put_deadlines(
            &copy_dir,
            &[
                deadline("b.test", NOW + 200, Some(20), 2),
                deadline("c.test", until, Some(7), 2),
            ],
        );
        let before = (rows(&local), deadlines(&local), settles(&local));
        for result in [preview(&local, &copy), merge(&local, &copy)] {
            let message = result.as_ref().err().map(ToString::to_string);
            match (refused, result) {
                (
                    true,
                    Err(StoreError::QuarantineCopyPastBound {
                        apex,
                        until: found,
                        bound,
                    }),
                ) => {
                    assert_eq!((apex.as_str(), found, bound), ("c.test.", until, latest));
                    if until == latest + 1 {
                        assert_eq!(
                            message.unwrap(),
                            "the copy of the serial witness in the archive holds a quarantine \
                             row of c.test. with the deadline 6088156096, past 6088156095, the \
                             latest that a write of this server makes by now, in seconds since \
                             1970. The copy is damaged, and the restore merges nothing of it. \
                             Restore another archive"
                        );
                    }
                }
                (false, Ok(_)) => {}
                (_, other) => panic!("until {until}: {other:?}"),
            }
        }
        if refused {
            assert_eq!(
                (rows(&local), deadlines(&local), settles(&local)),
                before,
                "until {until}"
            );
            assert_eq!(local.file().unwrap().history_lost, None);
        } else {
            assert_eq!(
                deadline_of(&local, "c.test"),
                Some(deadline("c.test", latest, Some(7), 2))
            );
            assert_eq!(
                local.file().unwrap().history_lost,
                Some(UnixSeconds::new(NOW))
            );
        }
    }
}

/// The commands of a server can write a quarantine row whose deadline lies past its time plus its
/// own EXPIRE: a reset of a row with no EXPIRE counts 2^32 - 1 seconds, and a later accept with a
/// stated EXPIRE raises the EXPIRE of the row and leaves its deadline, with the id of the reset.
/// Such a copy merges whole, because the bound of a copy is the time of the merge plus
/// 2^32 - 1 seconds, and no smaller one. The test holds that the row is that case: its deadline
/// lies past the time of the merge plus its EXPIRE.
#[test]
fn a_copy_row_whose_deadline_passes_its_own_expire_merges() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(&copy, &[expiring(served("a.test", 1, 5), None)]);
    let reset = command_at(
        &copy,
        &[WitnessWrite::Reset {
            apex: apex("a.test"),
        }],
        NOW - 100,
    );
    command_at(
        &copy,
        &[WitnessWrite::Accept {
            row: expiring(served("a.test", 5, 6), None),
            head: FreezeHead::NotFrozen,
            stated_expire: Some(1_000),
        }],
        NOW - 50,
    );
    let written = deadline_of(&copy, "a.test").unwrap();
    let held = QuarantineRow {
        apex: apex("a.test"),
        until: UnixSeconds::new(NOW - 100 + i64::from(UNKNOWN_EXPIRE)),
        max_expire: Some(1_000),
        command: reset,
        old: OldSerials::EVERY,
    };
    assert_eq!(written, held);
    assert!(held.until > UnixSeconds::new(NOW + 1_000));

    merge(&local, &copy).unwrap();
    assert_eq!(deadline_of(&local, "a.test"), Some(held));
    assert_eq!(rows(&local), [expiring(served("a.test", 5, 6), None)]);
}

/// A passed quarantine row of the copy comes in where a witness row of the merged store stands at
/// its apex, of this node or of the copy, because the prune keeps such a row, and stays out where
/// none stands. The control: a row before its deadline comes in either way.
#[test]
fn a_passed_row_of_the_copy_comes_in_beside_a_witness_row_of_either_side() {
    let (_dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("p.test", 1, 5)]);
    hold(&copy, &[served("r.test", 1, 5)]);
    put_deadlines(
        &copy_dir,
        &[
            deadline("p.test", NOW - 1, Some(10), 2),
            deadline("q.test", NOW - 1, Some(10), 2),
            deadline("r.test", NOW - 1, Some(10), 2),
            deadline("s.test", NOW + 1, Some(10), 2),
        ],
    );
    merge(&local, &copy).unwrap();
    let held = |name: &str| deadline_of(&local, name).is_some();
    assert!(held("p.test"), "a witness row of this node");
    assert!(held("r.test"), "a witness row of the copy");
    assert!(!held("q.test"), "no witness row, and its deadline passed");
    assert!(held("s.test"), "before its deadline");
}

/// Set the old serials of the quarantine row of `name` in the file of `dir` by hand.
fn put_old(dir: &tempfile::TempDir, name: &str, old: OldSerials) {
    by_hand(dir)
        .execute(
            "UPDATE quarantine SET old_first = ?1, old_last = ?2 WHERE apex = ?3",
            params![old.first().value(), old.last().value(), apex(name)],
        )
        .unwrap();
}

/// The merge keeps, for an apex on both sides, the shortest arc that holds both arcs of old
/// serials, and every serial where one side holds every serial, as a copy of an older build does.
/// The controls: an apex on one side keeps its own arc, and a second merge
/// changes nothing. Break: the union keeps the local arc, and the first case holds 10 to 20.
#[test]
fn the_merge_takes_the_shortest_arc_of_both_sides() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    put_deadlines(
        &dir,
        &[
            QuarantineRow {
                old: OldSerials::new(Serial::new(10), Serial::new(20)),
                ..deadline("a.test", NOW + 100, Some(10), 1)
            },
            QuarantineRow {
                old: OldSerials::new(Serial::new(10), Serial::new(20)),
                ..deadline("b.test", NOW + 100, Some(10), 1)
            },
            QuarantineRow {
                old: OldSerials::new(Serial::new(10), Serial::new(20)),
                ..deadline("c.test", NOW + 100, Some(10), 1)
            },
        ],
    );
    put_deadlines(
        &copy_dir,
        &[
            deadline("a.test", NOW + 100, Some(10), 2),
            deadline("b.test", NOW + 100, Some(10), 2),
        ],
    );
    put_old(
        &copy_dir,
        "a.test",
        OldSerials::new(Serial::new(30), Serial::new(40)),
    );
    merge(&local, &copy).unwrap();
    let old = |name: &str| deadline_of(&local, name).map(|row| row.old);
    assert_eq!(
        old("a.test"),
        Some(OldSerials::new(Serial::new(10), Serial::new(40)))
    );
    assert_eq!(
        old("b.test"),
        Some(OldSerials::EVERY),
        "the copy held every serial"
    );
    assert_eq!(
        old("c.test"),
        Some(OldSerials::new(Serial::new(10), Serial::new(20))),
        "one side alone"
    );
    let merged = deadlines(&local);
    merge(&local, &copy).unwrap();
    assert_eq!(deadlines(&local), merged);
}
