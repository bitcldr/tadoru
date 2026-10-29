use rusqlite::params;

use super::*;
use crate::witness::tests::{NOW, apex, by_hand, row, served, store};
use crate::witness::{COLUMNS, import_allows};

const HALF: u32 = 1 << 31;

/// A witness of its own with the lineage of `local`, as the copy in a backup of this node holds.
fn copy_of(local: &SerialWitness) -> (tempfile::TempDir, SerialWitness) {
    let (dir, copy) = store();
    by_hand(&dir)
        .execute(
            "UPDATE store SET lineage = ?1",
            params![local.file().unwrap().lineage.as_slice()],
        )
        .unwrap();
    (dir, copy)
}

/// The rows of `store`, with no row past the bound.
fn rows(store: &SerialWitness) -> Vec<WitnessRow> {
    let read = store.read_all().unwrap();
    assert_eq!(read.past_bound, []);
    read.rows
}

/// Write `rows` into `store` by a restore of each, as a witness of a node with no loss holds them.
fn hold(store: &SerialWitness, rows: &[WitnessRow]) {
    let writes: Vec<WitnessWrite> = rows.iter().cloned().map(WitnessWrite::Import).collect();
    store.record(&writes).unwrap();
}

/// `row` with the zone id `zone`, so a test sees from which side a row came.
fn of_zone(row: WitnessRow, zone: &str) -> WitnessRow {
    WitnessRow {
        zone_id: Some(zone.to_string()),
        ..row
    }
}

/// `row` with no digest, as `raise` writes it.
fn raised(row: WitnessRow) -> WitnessRow {
    WitnessRow {
        digest: None,
        ..row
    }
}

/// Put `rows` into the file of `dir` by hand, in one transaction, past every rule of the store.
fn put(dir: &tempfile::TempDir, rows: &[WitnessRow]) {
    let mut connection = by_hand(dir);
    let transaction = connection.transaction().unwrap();
    for row in rows {
        transaction
            .execute(
                &format!(
                    "INSERT INTO witness ({COLUMNS}) VALUES (?1, 'x.', ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
                ),
                params![
                    row.apex,
                    row.first,
                    row.serial,
                    row.digest.as_ref().map(<[u8; 32]>::as_slice),
                    row.digest_version,
                    row.state.label(),
                    row.zone_id,
                    row.served_at,
                ],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

fn lose_history(dir: &tempfile::TempDir) {
    by_hand(dir)
        .execute("UPDATE store SET history_lost = 50", [])
        .unwrap();
}

/// The kinds of a merge, in the order of the apex.
fn kinds(merge: &WitnessMerge) -> Vec<MergeKind> {
    merge.rows.iter().map(|row| row.kind).collect()
}

/// With one F, W becomes the one of the two that is ahead by RFC 1982 from F, and its digest and
/// zone go with it. A W of the copy that is behind leaves the row as it was. The serials near the
/// top of the space wrap: 2^32 - 2 is behind 5 from F at 2^32 - 10, and 3 is ahead of 2^32 - 2. A
/// copy 2^31 from the row, with another F, leaves the row as it was. A W of the copy 2^31 - 1 past
/// F, the last one inside the bound, comes in.
#[test]
fn the_merge_raises_a_row_and_never_lowers_one() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    let top = u32::MAX - 9;
    hold(
        &local,
        &[
            served("a.test", 10, 20),
            served("b.test", 10, 30),
            served("c.test", top, 5),
            served("d.test", top, u32::MAX - 1),
            served("e.test", 0, 0),
            served("f.test", 1, 1),
        ],
    );
    hold(
        &copy,
        &[
            of_zone(row("a.test", 10, 25, 2, WitnessState::Served), "copy"),
            of_zone(row("b.test", 10, 25, 2, WitnessState::Served), "copy"),
            of_zone(
                row("c.test", top, u32::MAX - 1, 2, WitnessState::Served),
                "copy",
            ),
            of_zone(row("d.test", top, 3, 2, WitnessState::Served), "copy"),
            of_zone(row("e.test", HALF, HALF, 2, WitnessState::Served), "copy"),
            of_zone(row("f.test", 1, HALF, 2, WitnessState::Served), "copy"),
        ],
    );
    let merge = local.merge(&copy, NOW).unwrap();
    assert_eq!(
        kinds(&merge),
        [
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::OneFirst,
            MergeKind::TwoFirstsPastBound,
            MergeKind::OneFirst,
        ]
    );
    assert_eq!(
        rows(&local),
        [
            of_zone(row("a.test", 10, 25, 2, WitnessState::Served), "copy"),
            served("b.test", 10, 30),
            served("c.test", top, 5),
            of_zone(row("d.test", top, 3, 2, WitnessState::Served), "copy"),
            row("e.test", 0, 0, 1, WitnessState::Fenced),
            of_zone(row("f.test", 1, HALF, 2, WitnessState::Served), "copy"),
        ]
    );
}

/// A fence on either side gives a fenced row, whatever the serials and the digests say (SWF-002).
/// A fenced row of the witness takes a newer served W of the copy and stays fenced. The control:
/// two served rows of one F merge served.
#[test]
fn a_fence_on_either_side_gives_a_fenced_row() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            row("a.test", 10, 20, 1, WitnessState::Fenced),
            served("b.test", 10, 20),
            served("c.test", 10, 20),
            served("d.test", 10, 20),
        ],
    );
    hold(
        &copy,
        &[
            served("a.test", 10, 30),
            row("b.test", 10, 20, 1, WitnessState::Fenced),
            row("c.test", 10, 10, 2, WitnessState::Fenced),
            served("d.test", 10, 30),
        ],
    );
    local.merge(&copy, NOW).unwrap();
    assert_eq!(
        rows(&local),
        [
            row("a.test", 10, 30, 1, WitnessState::Fenced),
            row("b.test", 10, 20, 1, WitnessState::Fenced),
            row("c.test", 10, 20, 1, WitnessState::Fenced),
            served("d.test", 10, 30),
        ]
    );
}

/// Two served rows of one F and one W with another digest, another digest version, or no digest:
/// the row of the witness stays as it is (SWE-001), so only the content of this node serves at W.
/// A row of the copy with no digest, after a `raise`, comes in where it is ahead.
#[test]
fn at_one_serial_the_digest_of_the_witness_stays() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            served("a.test", 10, 20),
            served("b.test", 10, 20),
            raised(served("c.test", 10, 20)),
            served("d.test", 10, 20),
        ],
    );
    hold(
        &copy,
        &[
            row("a.test", 10, 20, 2, WitnessState::Served),
            WitnessRow {
                digest_version: 2,
                ..served("b.test", 10, 20)
            },
            served("c.test", 10, 20),
            raised(served("d.test", 10, 21)),
        ],
    );
    local.merge(&copy, NOW).unwrap();
    assert_eq!(
        rows(&local),
        [
            served("a.test", 10, 20),
            served("b.test", 10, 20),
            raised(served("c.test", 10, 20)),
            raised(served("d.test", 10, 21)),
        ]
    );
}

/// Two first serials meet: the row keeps the local F and comes in fenced, with the W that is ahead
/// where it lies inside the bound from the local F. The control: one F merges served.
#[test]
fn two_first_serials_give_a_fenced_row() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(
        &local,
        &[
            served("a.test", 10, 20),
            served("b.test", 10, 20),
            served("c.test", 10, 20),
        ],
    );
    hold(
        &copy,
        &[
            of_zone(row("a.test", 5, 30, 2, WitnessState::Served), "copy"),
            served("b.test", 5, 15),
            served("c.test", 10, 30),
        ],
    );
    let merge = local.merge(&copy, NOW).unwrap();
    assert_eq!(
        kinds(&merge),
        [
            MergeKind::TwoFirsts,
            MergeKind::TwoFirsts,
            MergeKind::OneFirst
        ]
    );
    assert_eq!(
        rows(&local),
        [
            of_zone(row("a.test", 10, 30, 2, WitnessState::Fenced), "copy"),
            row("b.test", 10, 20, 1, WitnessState::Fenced),
            served("c.test", 10, 30),
        ]
    );
}

/// Two first serials, and the W of the copy at or past the bound from the local F (RSA-006): the
/// store holds no row past the bound, so the row keeps the local F and W, and comes in fenced. The
/// merge names the W of the copy, which a `raise` or a `reset` must pass. The control: a W of the
/// copy 2^31 - 1 past the local F comes in, fenced.
#[test]
fn two_first_serials_past_the_bound_keep_the_serial_of_the_witness() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    let reset = |name: &str| served(name, HALF + 50, HALF + 60);
    hold(
        &local,
        &[
            served("a.test", 100, 200),
            served("b.test", 100, 200),
            reset("c.test"),
            reset("d.test"),
            reset("e.test"),
        ],
    );
    hold(
        &copy,
        &[
            served("a.test", 100 + HALF, 100 + HALF),
            served("b.test", HALF, 99 + HALF),
            served("c.test", 10, 1000),
            served("d.test", 10, 55),
            served("e.test", 10, 60),
        ],
    );
    let merge = local.merge(&copy, NOW).unwrap();
    assert_eq!(
        merge.rows[0],
        MergedRow {
            apex: apex("a.test"),
            kind: MergeKind::TwoFirstsPastBound,
            local: Some(served("a.test", 100, 200).content()),
            archive: served("a.test", 100 + HALF, 100 + HALF).content(),
            merged: row("a.test", 100, 200, 1, WitnessState::Fenced).content(),
        }
    );
    // Past the bound from the local F: 1000 is behind the local W, so the next serial passes it.
    // 55 is ahead of the local W, and 60 lies exactly 2^31 from it.
    assert_eq!(
        kinds(&merge)[1..],
        [
            MergeKind::TwoFirsts,
            MergeKind::TwoFirsts,
            MergeKind::TwoFirstsPastBound,
            MergeKind::TwoFirstsPastBound,
        ]
    );
    let fenced = |name: &str| row(name, HALF + 50, HALF + 60, 1, WitnessState::Fenced);
    assert_eq!(
        rows(&local),
        [
            row("a.test", 100, 200, 1, WitnessState::Fenced),
            row("b.test", 100, 99 + HALF, 1, WitnessState::Fenced),
            fenced("c.test"),
            fenced("d.test"),
            fenced("e.test"),
        ]
    );
}

/// In a witness with a lost history, a row that the merge adds or changes comes in fenced, and a
/// row that it leaves as it was keeps its state (RSA-005). So an apex with no row comes in fenced
/// from a served row. The control: the same merge into a witness with its history merges served.
#[test]
fn a_lost_history_fences_each_row_that_the_merge_adds_or_changes() {
    for lost in [false, true] {
        let (dir, local) = store();
        let (_copy_dir, copy) = copy_of(&local);
        hold(&local, &[served("a.test", 1, 5), served("b.test", 1, 5)]);
        if lost {
            lose_history(&dir);
        }
        hold(
            &copy,
            &[
                served("a.test", 1, 5),
                served("b.test", 1, 9),
                served("c.test", 3, 3),
            ],
        );
        let merge = local.merge(&copy, NOW).unwrap();
        assert_eq!(merge.rows[2].kind, MergeKind::New);
        let changed = if lost {
            WitnessState::Fenced
        } else {
            WitnessState::Served
        };
        assert_eq!(
            rows(&local),
            [
                served("a.test", 1, 5),
                row("b.test", 1, 9, 1, changed),
                row("c.test", 3, 3, 1, changed),
            ],
            "lost: {lost}"
        );
        assert_eq!(local.file().unwrap().history_lost, lost.then_some(50));
    }
}

/// A copy with a lost history carries its mark into a witness that has none, in the transaction of
/// the rows and before them (ADR-197). So a row that the copy adds or changes comes in fenced, and
/// no writer seeds a row of an apex that has none. The preview leaves the mark as it was. A
/// witness with a mark of its own keeps it. The control: a copy with its history merges served and
/// sets no mark.
#[test]
fn a_copy_with_a_lost_history_carries_its_mark() {
    for copy_lost in [false, true] {
        let (_dir, local) = store();
        let (copy_dir, copy) = copy_of(&local);
        hold(&local, &[served("a.test", 1, 5), served("c.test", 1, 5)]);
        hold(&copy, &[served("a.test", 1, 9), served("b.test", 2, 2)]);
        if copy_lost {
            lose_history(&copy_dir);
        }
        let preview = local.preview_merge(&copy, NOW).unwrap();
        assert_eq!(local.file().unwrap().history_lost, None);
        let merge = local.merge(&copy, NOW).unwrap();
        assert_eq!(merge, preview);
        assert_eq!(
            (merge.marked_lost, merge.copy.history_lost),
            (copy_lost, copy_lost.then_some(50))
        );
        assert_eq!(local.file().unwrap().history_lost, copy_lost.then_some(NOW));
        let state = if copy_lost {
            WitnessState::Fenced
        } else {
            WitnessState::Served
        };
        assert_eq!(
            rows(&local),
            [
                row("a.test", 1, 9, 1, state),
                row("b.test", 2, 2, 1, state),
                served("c.test", 1, 5),
            ],
            "copy lost: {copy_lost}"
        );
        let seed = local.record(&[WitnessWrite::Serve(served("new.test", 7, 7))]);
        match copy_lost {
            false => seed.unwrap(),
            true => assert!(
                matches!(&seed, Err(StoreError::WitnessRefused { problem, .. })
                    if problem.contains("history")),
                "{seed:?}"
            ),
        }
    }

    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    lose_history(&dir);
    by_hand(&copy_dir)
        .execute("UPDATE store SET history_lost = 70", [])
        .unwrap();
    assert!(!local.merge(&copy, NOW).unwrap().marked_lost);
    assert_eq!(local.file().unwrap().history_lost, Some(50));
}

/// A copy of another lineage says nothing that this node served (SWC-002): each row that it adds or
/// changes comes in fenced, and a row that it leaves as it was keeps its state. It sets no mark. The
/// merge gives the lineage of the copy. The control: a copy of the lineage of the witness merges
/// served.
#[test]
fn a_copy_of_another_lineage_fences_each_row_that_it_adds_or_changes() {
    for foreign in [false, true] {
        let (_dir, local) = store();
        let (_copy_dir, copy) = if foreign { store() } else { copy_of(&local) };
        hold(&local, &[served("a.test", 1, 5), served("b.test", 1, 5)]);
        hold(
            &copy,
            &[
                served("a.test", 1, 5),
                served("b.test", 1, 9),
                served("c.test", 3, 3),
            ],
        );
        let merge = local.merge(&copy, NOW).unwrap();
        assert_eq!(merge.copy.lineage, copy.file().unwrap().lineage);
        assert_eq!(merge.copy.lineage != local.file().unwrap().lineage, foreign);
        assert!(!merge.marked_lost);
        assert_eq!(local.file().unwrap().history_lost, None);
        let changed = if foreign {
            WitnessState::Fenced
        } else {
            WitnessState::Served
        };
        assert_eq!(
            rows(&local),
            [
                served("a.test", 1, 5),
                row("b.test", 1, 9, 1, changed),
                row("c.test", 3, 3, 1, changed),
            ],
            "foreign: {foreign}"
        );
    }
}

/// A union of the apexes past the limit fails before any change, and names the union (SWR-005).
/// The control: a union of exactly the limit, with an apex that both hold, merges.
#[test]
fn a_union_of_the_apexes_past_the_limit_fails_before_any_change() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    let held = 60_000;
    let local_rows: Vec<WitnessRow> = (0..held)
        .map(|at| served(&format!("l{at}.test"), 1, 1))
        .collect();
    put(&dir, &local_rows);
    let others = MAX_WITNESS_ROWS - held;
    let mut copy_rows: Vec<WitnessRow> = (0..others)
        .map(|at| served(&format!("c{at}.test"), 1, 1))
        .collect();
    copy_rows.push(served("l7.test", 1, 2));
    put(&copy_dir, &copy_rows);
    put(&copy_dir, &[served("over.test", 1, 1)]);

    match local.merge(&copy, NOW) {
        Err(StoreError::WitnessFull { rows, limit }) => {
            assert_eq!((rows, limit), (MAX_WITNESS_ROWS + 1, MAX_WITNESS_ROWS));
        }
        other => panic!("not full: {other:?}"),
    }
    let read = rows(&local);
    assert_eq!(read.len(), held);
    assert!(read.contains(&served("l7.test", 1, 1)));

    by_hand(&copy_dir)
        .execute(
            "DELETE FROM witness WHERE apex = ?1",
            params![apex("over.test")],
        )
        .unwrap();
    local.merge(&copy, NOW).unwrap();
    let read = rows(&local);
    assert_eq!(read.len(), MAX_WITNESS_ROWS);
    assert!(read.contains(&served("l7.test", 1, 2)));
}

/// A row of the copy past the bound fails the merge, and so does a row of the witness past the
/// bound that the copy names. Neither changes anything. The control: a row of the witness past
/// the bound that the copy does not name stays apart, and the merge runs.
#[test]
fn a_row_past_the_bound_on_either_side_fails_the_merge() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    put(
        &copy_dir,
        &[served("a.test", 1, 1), served("b.test", 7, 7 + HALF)],
    );
    match local.merge(&copy, NOW) {
        Err(StoreError::WitnessCopyPastBound {
            apex,
            first,
            serial,
        }) => assert_eq!((apex.as_str(), first, serial), ("b.test.", 7, 7 + HALF)),
        other => panic!("not past the bound: {other:?}"),
    }
    assert_eq!(rows(&local), []);

    by_hand(&copy_dir)
        .execute(
            "DELETE FROM witness WHERE apex = ?1",
            params![apex("b.test")],
        )
        .unwrap();
    put(&copy_dir, &[served("c.test", 1, 1)]);
    put(
        &dir,
        &[served("c.test", 9, 9 + HALF), served("d.test", 9, 9 + HALF)],
    );
    match local.merge(&copy, NOW) {
        Err(StoreError::WitnessPastBound { apex, .. }) => assert_eq!(apex, "c.test."),
        other => panic!("not past the bound: {other:?}"),
    }
    assert_eq!(local.read_all().unwrap().rows, []);

    by_hand(&dir)
        .execute(
            "DELETE FROM witness WHERE apex = ?1",
            params![apex("c.test")],
        )
        .unwrap();
    local.merge(&copy, NOW).unwrap();
    let read = local.read_all().unwrap();
    assert_eq!(read.rows, [served("a.test", 1, 1), served("c.test", 1, 1)]);
    assert_eq!(read.past_bound.len(), 1);
}

/// The preview gives what the merge then does, and changes nothing. It does not spend an armed
/// seam, and a merge that fails through the seam writes nothing. The control: the next merge lands.
#[test]
fn the_preview_gives_the_merge_and_a_failed_merge_writes_nothing() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9), served("b.test", 2, 2)]);
    local.fail_next_write();
    let preview = local.preview_merge(&copy, NOW).unwrap();
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    let failed = local.merge(&copy, NOW);
    assert!(
        matches!(&failed, Err(StoreError::Failed { problem, .. }) if problem.contains("seam")),
        "{failed:?}"
    );
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    assert_eq!(local.merge(&copy, NOW).unwrap(), preview);
    assert_eq!(
        rows(&local),
        [served("a.test", 1, 9), served("b.test", 2, 2)]
    );
}

/// A small generator of the property test, seeded so a failure repeats.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[usize::try_from(self.next() % from.len() as u64).unwrap()]
    }

    /// A serial from the edges of the circle, or anywhere.
    fn serial(&mut self) -> u32 {
        let any = u32::try_from(self.next() >> 32).unwrap();
        self.pick(&[0, 1, HALF - 1, HALF, HALF + 1, u32::MAX, any, any])
    }

    /// A row of `x.test` with W inside the bound from F.
    fn row(&mut self) -> WitnessRow {
        let first = self.serial();
        let any = u32::try_from(self.next() >> 33).unwrap();
        let offset = self.pick(&[0, 1, 2, HALF - 2, HALF - 1, any]);
        WitnessRow {
            digest: self.pick(&[Some([1; 32]), Some([2; 32]), None]),
            digest_version: self.pick(&[1, 2]),
            state: self.pick(&[WitnessState::Served, WitnessState::Fenced]),
            ..served("x.test", first, first.wrapping_add(offset))
        }
    }
}

/// Over seeded pairs of rows, the edges of the circle included, every merge keeps the local F,
/// never lowers W, never passes the bound, keeps the local digest at the local W, keeps each fence,
/// fences each change in a witness with a lost history, and passes the rule of an import. The
/// loop counts the rules that it meets, and a served row out of two served rows of one F, so the
/// sample reaches each case.
#[test]
fn every_merge_raises_keeps_each_fence_and_passes_the_import() {
    let mut seeded = Seeded(0x7ad0_2026_1028_0006);
    let mut met = [0_usize; 4];
    let mut served_out = 0;
    for _ in 0..200_000 {
        let lost = seeded.next() & 1 == 1;
        let local = (!seeded.next().is_multiple_of(8)).then(|| seeded.row());
        let archive = seeded.row();
        let (merged, kind) = merge_row(local.as_ref(), &archive, lost);
        met[kind as usize] += 1;
        let case = format!("{local:?} {archive:?} lost {lost}");
        import_allows(local.as_ref(), &merged, lost).unwrap_or_else(|problem| {
            panic!("the import refuses the merge: {problem}: {case}");
        });
        assert!(is_inside_bound(merged.serial, merged.first), "{case}");
        let Some(local) = local else {
            assert_eq!(merged.first, archive.first, "{case}");
            assert_eq!(merged.serial, archive.serial, "{case}");
            assert_eq!(
                merged.state == WitnessState::Fenced,
                lost || archive.state == WitnessState::Fenced,
                "{case}"
            );
            continue;
        };
        let from_first = |serial: u32| serial.wrapping_sub(local.first);
        if kind == MergeKind::TwoFirstsPastBound {
            assert!(!is_inside_bound(archive.serial, local.first), "{case}");
            assert!(!is_ahead(local.serial, archive.serial), "{case}");
        }
        assert_eq!(merged.first, local.first, "{case}");
        assert!(
            from_first(merged.serial) >= from_first(local.serial),
            "{case}"
        );
        assert!(
            [local.serial, archive.serial].contains(&merged.serial),
            "{case}"
        );
        if merged.serial == local.serial {
            assert_eq!(
                (merged.digest, merged.digest_version),
                (local.digest, local.digest_version),
                "{case}"
            );
        }
        let fenced = merged.state == WitnessState::Fenced;
        if local.state == WitnessState::Fenced
            || archive.state == WitnessState::Fenced
            || local.first != archive.first
        {
            assert!(fenced, "{case}");
        }
        if lost && content(&merged) != content(&local) {
            assert!(fenced, "{case}");
        }
        if !fenced && local.state == WitnessState::Served && archive.state == WitnessState::Served {
            served_out += 1;
        }
    }
    assert!(met.iter().all(|&count| count > 100), "{met:?}");
    assert!(served_out > 100, "{served_out}");
}
