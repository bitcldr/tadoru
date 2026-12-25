use rusqlite::params;

use super::*;
use crate::witness::tests::RESTORE;
use crate::witness::tests::{NOW, apex, by_hand, row, served, store};
use crate::witness::{
    APPLIED_KEEP_SECONDS, AppliedCommand, COLUMNS, FreezeHead, IntendedRow, IntentVersion,
    WitnessCommandKind, WitnessIntent, import_allows, settle_of, settle_restored_witness_commands,
    settle_witness_commands,
};

const HALF: u32 = 1 << 31;

/// A ledger file of its own, as a restore puts it in place.
fn ledger() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, ledger)
}

/// The merge of `copy` into `local` at [`NOW`], with a fresh ledger in place.
fn merge(local: &SerialWitness, copy: &SerialWitness) -> Result<WitnessMerge, StoreError> {
    local.merge(copy, &ledger().1, &RESTORE, UnixSeconds::new(NOW))
}

/// The preview of that merge.
fn preview(local: &SerialWitness, copy: &SerialWitness) -> Result<WitnessMerge, StoreError> {
    local.preview_merge(copy, &ledger().1, &RESTORE, UnixSeconds::new(NOW))
}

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
                    "INSERT INTO witness ({COLUMNS})
                     VALUES (?1, 'x.', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
                ),
                params![
                    row.apex,
                    row.first.value(),
                    row.serial.value(),
                    row.digest.as_ref().map(<[u8; 32]>::as_slice),
                    row.digest_version,
                    row.state.label(),
                    row.zone_id,
                    row.served_at.value(),
                    row.max_expire,
                    row.spent_at.map(UnixSeconds::value),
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
    let merge = merge(&local, &copy).unwrap();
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

/// A fence on either side gives a fenced row, whatever the serials and the digests say. A fenced
/// row of the witness takes a newer served W of the copy and stays fenced. The control: two served
/// rows of one F merge served.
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
    merge(&local, &copy).unwrap();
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
/// the row of the witness stays as it is, so only the content of this node serves at W. A row of
/// the copy with no digest, after a `raise`, comes in where it is ahead.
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
    merge(&local, &copy).unwrap();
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
    let merge = merge(&local, &copy).unwrap();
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

/// Two first serials, and the W of the copy at or past the bound from the local F: the store holds
/// no row past the bound, so the row keeps the local F and W, and comes in fenced. The merge names
/// the W of the copy, which a `raise` or a `reset` must pass. The control: a W of the copy 2^31 - 1
/// past the local F comes in, fenced.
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
    let merge = merge(&local, &copy).unwrap();
    assert_eq!(
        merge.rows[0],
        MergedRow {
            apex: apex("a.test"),
            kind: MergeKind::TwoFirstsPastBound,
            local: Some(served("a.test", 100, 200).content()),
            archive: served("a.test", 100 + HALF, 100 + HALF).content(),
            merged: row("a.test", 100, 200, 1, WitnessState::Fenced).content(),
            spent: None,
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
/// row that it leaves as it was keeps its state. So an apex with no row comes in fenced from a
/// served row. The control: the same merge into a witness with its history merges served.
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
        let merge = merge(&local, &copy).unwrap();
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
        assert_eq!(
            local.file().unwrap().history_lost.map(UnixSeconds::value),
            lost.then_some(50)
        );
    }
}

/// A copy with a lost history carries its mark into a witness that has none, in the transaction of
/// the rows and before them. So a row that the copy adds or changes comes in fenced, and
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
        let preview = preview(&local, &copy).unwrap();
        assert_eq!(local.file().unwrap().history_lost, None);
        let merge = merge(&local, &copy).unwrap();
        assert_eq!(merge, preview);
        assert_eq!(
            (
                merge.marked_lost,
                merge.copy.history_lost.map(UnixSeconds::value)
            ),
            (copy_lost, copy_lost.then_some(50))
        );
        assert_eq!(
            local.file().unwrap().history_lost.map(UnixSeconds::value),
            copy_lost.then_some(NOW)
        );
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
    assert!(!merge(&local, &copy).unwrap().marked_lost);
    assert_eq!(
        local.file().unwrap().history_lost,
        Some(UnixSeconds::new(50))
    );
}

/// A copy of another lineage says nothing that this node served: each row that it adds or changes
/// comes in fenced, and a row that it leaves as it was keeps its state. It sets no mark. The merge
/// gives the lineage of the copy. The control: a copy of the lineage of the witness merges served.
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
        let merge = merge(&local, &copy).unwrap();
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

/// A union of the apexes past the limit fails before any change, and names the union. The control:
/// a union of exactly the limit, with an apex that both hold, merges.
#[test]
fn a_union_of_the_apexes_past_the_limit_fails_before_any_change() {
    if !crate::witness::tests::alone(
        "witness::merge::tests::a_union_of_the_apexes_past_the_limit_fails_before_any_change",
    ) {
        return;
    }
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

    match merge(&local, &copy) {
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
    merge(&local, &copy).unwrap();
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
    match merge(&local, &copy) {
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
    busy(&dir, &copy_dir);
    let before = settles(&local);
    match merge(&local, &copy) {
        Err(StoreError::WitnessPastBound { apex, .. }) => assert_eq!(apex, "c.test."),
        other => panic!("not past the bound: {other:?}"),
    }
    assert_eq!(local.read_all().unwrap().rows, []);
    assert_eq!(settles(&local), before);

    by_hand(&dir)
        .execute(
            "DELETE FROM witness WHERE apex = ?1",
            params![apex("c.test")],
        )
        .unwrap();
    merge(&local, &copy).unwrap();
    let read = local.read_all().unwrap();
    assert_eq!(read.rows, [served("a.test", 1, 1), served("c.test", 1, 1)]);
    assert_eq!(read.past_bound.len(), 1);
    assert_eq!(settles(&local), BUSY_MERGED);
}

/// The preview gives what the merge then does, and changes nothing. It does not spend an armed
/// seam, and a merge that fails through the seam writes nothing. The control: the next merge lands.
#[test]
fn the_preview_gives_the_merge_and_a_failed_merge_writes_nothing() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9), served("b.test", 2, 2)]);
    busy(&dir, &copy_dir);
    let before = settles(&local);
    local.fail_next_write();
    let preview = preview(&local, &copy).unwrap();
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    assert_eq!(settles(&local), before);
    let failed = merge(&local, &copy);
    assert!(
        matches!(&failed, Err(StoreError::Failed { problem, .. }) if problem.contains("seam")),
        "{failed:?}"
    );
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    assert_eq!(settles(&local), before);
    assert_eq!(merge(&local, &copy).unwrap(), preview);
    assert_eq!(
        rows(&local),
        [served("a.test", 1, 9), served("b.test", 2, 2)]
    );
    assert_eq!(settles(&local), BUSY_MERGED);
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
            max_expire: self.pick(&[None, Some(0), Some(604_800), Some(u32::MAX)]),
            ..served("x.test", first, first.wrapping_add(offset))
        }
    }
}

/// Over seeded pairs of rows, the edges of the circle included, every merge keeps the local F,
/// never lowers W, never passes the bound, keeps the local digest at the local W, keeps each fence,
/// fences each change in a witness with a lost history, passes the rule of an import, and keeps the
/// larger EXPIRE of the two, whichever row stays. The loop counts the rules that it meets, and a
/// served row out of two served rows of one F, so the sample reaches each case.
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
        let expires = [
            local.as_ref().and_then(|local| local.max_expire),
            archive.max_expire,
        ];
        assert!(
            expires.iter().all(|&expire| expire <= merged.max_expire),
            "{case}"
        );
        assert!(expires.contains(&merged.max_expire), "{case}");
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
        let from_first = |serial: dns_proto::Serial| serial.distance_from(local.first);
        if kind == MergeKind::TwoFirstsPastBound {
            assert!(!is_inside_bound(archive.serial, local.first), "{case}");
            assert!(!local.serial.is_ahead_of(archive.serial), "{case}");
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

const DAY: i64 = 86_400;

/// Put an entry of `applied` into the file of `dir` by hand: the id `id`, the lineage of 16 octets
/// `lineage`, the fingerprint of 32 octets `fingerprint`, the time `at`, and the settle `settled`
/// at `settled_at`.
fn entry(
    dir: &tempfile::TempDir,
    id: u128,
    (lineage, fingerprint): ([u8; 16], [u8; 32]),
    at: i64,
    (settled, settled_at): (&str, Option<i64>),
) {
    by_hand(dir)
        .execute(
            "INSERT INTO applied VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id.to_be_bytes().as_slice(),
                lineage.as_slice(),
                fingerprint.as_slice(),
                at,
                settled,
                settled_at
            ],
        )
        .unwrap();
}

/// The lineage and fingerprint of an entry that no audit row names.
fn plain(fingerprint: u8) -> ([u8; 16], [u8; 32]) {
    ([9; 16], [fingerprint; 32])
}

/// Put `count` entries settled `applied` at `settled_at` into the file of `dir`, from the id
/// `from` on, in one transaction.
fn entries(dir: &tempfile::TempDir, from: u128, count: u128, settled_at: i64) {
    let mut connection = by_hand(dir);
    let transaction = connection.transaction().unwrap();
    for id in from..from + count {
        transaction
            .execute(
                "INSERT INTO applied VALUES (?1, ?2, ?3, ?4, 'applied', ?4)",
                params![
                    id.to_be_bytes().as_slice(),
                    [9_u8; 16].as_slice(),
                    [0_u8; 32].as_slice(),
                    settled_at
                ],
            )
            .unwrap();
    }
    transaction.commit().unwrap();
}

/// Each entry of `store`: the id as a number, the settle and its time.
fn settles(store: &SerialWitness) -> Vec<(u128, AppliedState, Option<i64>)> {
    store
        .entries()
        .unwrap()
        .into_iter()
        .map(|entry| {
            (
                u128::from_be_bytes(entry.command),
                entry.settled,
                entry.settled_at.map(UnixSeconds::value),
            )
        })
        .collect()
}

/// The intent of a raise of `a.test` to 7 with no row before.
fn raise_intent() -> WitnessIntent {
    WitnessIntent {
        version: IntentVersion::Two,
        kind: WitnessCommandKind::Raise,
        rows: vec![IntendedRow {
            stated: None,
            quarantine: None,
            apex: apex("a.test"),
            old: None,
            new: Some(raised(served("a.test", 7, 7)).content()),
            stated_old: None,
        }],
    }
}

/// An audit row of [`raise_intent`], with the id `id`, at `received` in `ledger`, for the witness
/// `file`.
fn received(ledger: &ControlStore, id: u128, file: &WitnessFile) -> WitnessAudit {
    ledger
        .record_witness_command(
            id.to_be_bytes(),
            &raise_intent(),
            "uid:1000",
            file,
            UnixSeconds::new(NOW - 60),
        )
        .unwrap()
}

/// The lineage and fingerprint of the entry that the audit rows of [`received`] for `file` name.
fn proven_by(file: &WitnessFile) -> ([u8; 16], [u8; 32]) {
    (file.lineage, raise_intent().fingerprint())
}

/// Fill both witnesses with one of each change that the union of `applied` makes: an entry of the
/// witness that the prune takes, an entry of the copy that comes in, and an open entry of the copy
/// that settles. A merge that fails late must leave all three as they were.
fn busy(dir: &tempfile::TempDir, copy_dir: &tempfile::TempDir) {
    entry(
        dir,
        0xa1,
        plain(1),
        NOW - 40 * DAY,
        ("applied", Some(NOW - 31 * DAY)),
    );
    entry(
        copy_dir,
        0xa2,
        plain(2),
        NOW - DAY,
        ("failed", Some(NOW - DAY)),
    );
    entry(copy_dir, 0xa3, plain(3), NOW - DAY, ("open", None));
}

/// What [`busy`] leaves after a merge that lands at [`NOW`].
const BUSY_MERGED: [(u128, AppliedState, Option<i64>); 2] = [
    (0xa2, AppliedState::Failed, Some(NOW - DAY)),
    (0xa3, AppliedState::Unknown, Some(NOW)),
];

/// An id of `applied` in both with two fingerprints fails the merge before any change: no row and
/// no entry moves. The control: the same fingerprint merges, the entry of the witness keeps its
/// settle, and an entry of the copy alone comes in.
#[test]
fn an_id_with_two_fingerprints_fails_the_merge_before_any_change() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9)]);
    entry(&dir, 1, plain(1), NOW - 20, ("applied", Some(NOW - 10)));
    entry(
        &copy_dir,
        1,
        plain(2),
        NOW - 20,
        ("unknown", Some(NOW - 10)),
    );
    entry(&copy_dir, 2, plain(3), NOW - 20, ("failed", Some(NOW - 10)));

    match merge(&local, &copy) {
        Err(StoreError::WitnessCommandConflict { command }) => {
            assert_eq!(command, "00000000000000000000000000000001");
        }
        other => panic!("no conflict: {other:?}"),
    }
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    assert_eq!(
        settles(&local),
        [(1, AppliedState::Applied, Some(NOW - 10))]
    );

    by_hand(&copy_dir)
        .execute(
            "UPDATE applied SET fingerprint = ?1 WHERE command = ?2",
            params![[1_u8; 32].as_slice(), 1_u128.to_be_bytes().as_slice()],
        )
        .unwrap();
    merge(&local, &copy).unwrap();
    assert_eq!(rows(&local), [served("a.test", 1, 9)]);
    assert_eq!(
        settles(&local),
        [
            (1, AppliedState::Applied, Some(NOW - 10)),
            (2, AppliedState::Failed, Some(NOW - 10)),
        ]
    );
}

/// The merge settles each open entry of the copy for good. An entry with no audit row in the ledger
/// that the restore puts in place settles `unknown`. An entry takes the state of its settled audit
/// row only where the row names its command, its lineage and its fingerprint, and the lineage and
/// the mark of a lost history of the copy. A row of the same id that names another intent, another
/// lineage or another mark settles the entry `unknown`. So no entry is open after it, and the
/// settle of the next writer has nothing to do.
#[test]
fn each_open_entry_settles_for_good_by_the_audit_row_that_proves_it() {
    let (_dir, local) = store();
    let (copy_dir, copy) = store();
    let (_ledger_dir, ledger) = ledger();
    let file = copy.file().unwrap();
    let other_lineage = WitnessFile {
        lineage: [1; 16],
        ..file
    };
    let other_mark = WitnessFile {
        history_lost: Some(UnixSeconds::new(5)),
        ..file
    };
    let cases = [
        (0x22, proven_by(&file), Some(file), AuditState::Applied),
        (0x33, proven_by(&file), None, AuditState::Unknown),
        (
            0x77,
            (file.lineage, [7; 32]),
            Some(file),
            AuditState::Unknown,
        ),
        (
            0x88,
            proven_by(&file),
            Some(other_lineage),
            AuditState::Unknown,
        ),
        (
            0x99,
            proven_by(&file),
            Some(other_mark),
            AuditState::Unknown,
        ),
    ];
    let mut expected = Vec::new();
    for (at, (id, provenance, audit_file, state)) in (0_i64..).zip(cases) {
        entry(&copy_dir, id, provenance, NOW - 50 + at, ("open", None));
        let summary = audit_file.map(|audit_file| {
            let audit = received(&ledger, id, &audit_file);
            ledger
                .settle_witness_command(
                    audit.command,
                    AuditState::Applied,
                    UnixSeconds::new(NOW - 5),
                )
                .unwrap();
            audit.summary
        });
        expected.push(SettledCommand {
            command: id.to_be_bytes(),
            state,
            summary,
        });
    }

    let merged = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(merged.settled, expected);
    assert_eq!(
        settles(&local),
        [
            (0x22, AppliedState::Applied, Some(NOW)),
            (0x33, AppliedState::Unknown, Some(NOW)),
            (0x77, AppliedState::Unknown, Some(NOW)),
            (0x88, AppliedState::Unknown, Some(NOW)),
            (0x99, AppliedState::Unknown, Some(NOW)),
        ]
    );
    assert_eq!(
        settle_witness_commands(&ledger, &local, UnixSeconds::new(NOW + 1)).unwrap(),
        []
    );
}

/// An audit row that the restored ledger holds at `received` settles `unknown`, by the rule of a
/// restore. The rule of [`settle_of`] reads `failed` here, because the witness in place has the
/// lineage of the row and no entry: an entry that settled and went with the prune since the backup
/// reads the same. The merge refuses the ledger until the settle. Its preview does not, and counts
/// the open entry of the copy that the row names as `unknown`, as the merge then settles it.
#[test]
fn a_restored_audit_row_at_received_settles_unknown_before_the_merge() {
    let (_dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    let (_ledger_dir, ledger) = ledger();
    hold(&copy, &[served("a.test", 1, 9)]);
    let file = local.file().unwrap();
    let audit = received(&ledger, 0x44, &file);
    entry(&copy_dir, 0x44, proven_by(&file), NOW - 59, ("open", None));
    assert_eq!(settle_of(&audit, &file, None), AuditState::Failed);

    match local.merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW)) {
        Err(StoreError::WitnessCommandOpen { command }) => {
            assert_eq!(command, "00000000000000000000000000000044");
        }
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(rows(&local), []);
    let unknown = SettledCommand {
        command: audit.command,
        state: AuditState::Unknown,
        summary: Some(audit.summary.clone()),
    };
    let preview = local
        .preview_merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(preview.settled, std::slice::from_ref(&unknown));

    let settled = settle_restored_witness_commands(&ledger, UnixSeconds::new(NOW)).unwrap();
    assert_eq!(settled, std::slice::from_ref(&unknown));
    let audit = ledger.witness_command(audit.command).unwrap().unwrap();
    assert_eq!(
        (audit.state, audit.settled_at.map(UnixSeconds::value)),
        (AuditState::Unknown, Some(NOW))
    );
    assert_eq!(
        settle_restored_witness_commands(&ledger, UnixSeconds::new(NOW)).unwrap(),
        []
    );
    let merged = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(merged.settled, [unknown]);
    assert_eq!(rows(&local), [served("a.test", 1, 9)]);
    assert_eq!(settles(&local), [(0x44, AppliedState::Unknown, Some(NOW))]);
}

/// Entries that the merge adds past 99,000 after the prune fail it before the transaction commits:
/// no row and no entry moves, and the old entries that the prune took come back. The control: a
/// union of exactly 99,000 merges, and the prune deletes the entries of each side settled 30 days
/// ago or more.
#[test]
fn entries_added_past_the_restored_limit_fail_before_the_transaction_commits() {
    if !crate::witness::tests::alone(
        "witness::merge::tests::entries_added_past_the_restored_limit_fail_before_the_transaction_commits",
    ) {
        return;
    }
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9)]);
    entries(&dir, 0, 50_000, NOW - DAY);
    entries(&dir, 500_000, 5, NOW - 31 * DAY);
    entries(&copy_dir, 1_000_000, 49_001, NOW - DAY);
    entries(&copy_dir, 1_500_000, 5, NOW - APPLIED_KEEP_SECONDS);

    match merge(&local, &copy) {
        Err(StoreError::WitnessAppliedFull { entries, limit }) => {
            assert_eq!((entries, limit), (99_001, MAX_RESTORED_APPLIED));
        }
        other => panic!("not full: {other:?}"),
    }
    assert_eq!(rows(&local), [served("a.test", 1, 5)]);
    assert_eq!(local.entries().unwrap().len(), 50_005);

    by_hand(&copy_dir)
        .execute(
            "DELETE FROM applied WHERE command = ?1",
            params![1_000_000_u128.to_be_bytes().as_slice()],
        )
        .unwrap();
    merge(&local, &copy).unwrap();
    assert_eq!(rows(&local), [served("a.test", 1, 9)]);
    let held = local.entries().unwrap();
    assert_eq!(held.len(), MAX_RESTORED_APPLIED);
    assert!(
        held.iter()
            .all(|entry| entry.settled_at == Some(UnixSeconds::new(NOW - DAY)))
    );
}

/// A table that holds more than 99,000 entries already, through the reserve of the commands, takes
/// a merge that adds none: entries that both hold, and entries of the copy that the prune takes at
/// once. The control: one entry more of the copy fails the merge, and names the count. The old
/// entries of the witness, which the prune takes, hide no entry that the merge adds.
#[test]
fn a_table_past_the_restored_limit_takes_a_merge_that_adds_no_entry() {
    if !crate::witness::tests::alone(
        "witness::merge::tests::a_table_past_the_restored_limit_takes_a_merge_that_adds_no_entry",
    ) {
        return;
    }
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&copy, &[served("a.test", 1, 9)]);
    entries(&dir, 0, 99_500, NOW - DAY);
    entries(&copy_dir, 7, 3, NOW - DAY);
    entries(&copy_dir, 1_000_000, 5, NOW - 31 * DAY);
    merge(&local, &copy).unwrap();
    assert_eq!(rows(&local), [served("a.test", 1, 9)]);
    assert_eq!(local.entries().unwrap().len(), 99_500);

    hold(&copy, &[served("a.test", 1, 10)]);
    entries(&copy_dir, 2_000_000, 1, NOW - DAY);
    entries(&dir, 3_000_000, 10, NOW - 31 * DAY);
    match merge(&local, &copy) {
        Err(StoreError::WitnessAppliedFull { entries, limit }) => {
            assert_eq!((entries, limit), (99_501, MAX_RESTORED_APPLIED));
        }
        other => panic!("not full: {other:?}"),
    }
    assert_eq!(rows(&local), [served("a.test", 1, 9)]);
}

/// The order of a restore: the settle of the audit rows of the stores in place, the ledger
/// replaced, the settle of its rows at `received`, then the merge. An entry left open by a crash
/// between step 2 and step 3 settles `applied` by its audit row before that row goes with the old
/// ledger. The control: the same restore with no settle first. The merge refuses the open entry,
/// and leaves it open, as the next settle of the old ledger needs it. The preview, which comes
/// before that settle, leaves the entry out and does not settle it.
#[test]
fn a_restore_settles_the_audit_rows_in_place_before_it_replaces_the_ledger() {
    for settle_first in [true, false] {
        let (dir, local) = store();
        let control = crate::state_file::testing::control(dir.path()).unwrap();
        hold(&local, &[served("a.test", 1, 5)]);
        let writes = [WitnessWrite::Raise {
            row: raised(served("a.test", 1, 7)),
            head: FreezeHead::NotFrozen,
            stated_expire: None,
            stated_old: None,
        }];
        let intent = local
            .intent_of(
                WitnessCommandKind::Raise,
                &writes,
                UnixSeconds::new(NOW - 60),
            )
            .unwrap();
        let file = local.file().unwrap();
        let audit = control
            .record_witness_command(
                [0x55; 16],
                &intent,
                "uid:1000",
                &file,
                UnixSeconds::new(NOW - 60),
            )
            .unwrap();
        let command: AppliedCommand = audit.applied_command();
        local
            .record_command(&command, &writes, UnixSeconds::new(NOW - 60))
            .unwrap();

        if settle_first {
            let settled =
                settle_witness_commands(&control, &local, UnixSeconds::new(NOW - 1)).unwrap();
            assert_eq!(settled[0].state, AuditState::Applied);
        }
        let (_ledger_dir, restored) = ledger();
        assert_eq!(
            settle_restored_witness_commands(&restored, UnixSeconds::new(NOW)).unwrap(),
            []
        );
        let (copy_dir, copy) = copy_of(&local);
        hold(&copy, &[served("a.test", 1, 9)]);
        entry(
            &copy_dir,
            0x56,
            plain(6),
            NOW - 10,
            ("failed", Some(NOW - 10)),
        );
        let entry = || local.applied([0x55; 16]).unwrap().unwrap();
        if settle_first {
            let merged = local
                .merge(&copy, &restored, &RESTORE, UnixSeconds::new(NOW))
                .unwrap();
            assert_eq!(merged.settled, []);
            assert_eq!(entry().settled, AppliedState::Applied);
            assert_eq!(rows(&local), [served("a.test", 1, 9)]);
            continue;
        }
        let refused = |result: Result<WitnessMerge, StoreError>| match result {
            Err(StoreError::WitnessCommandOpen { command }) => assert_eq!(command, "55".repeat(16)),
            other => panic!("not refused: {other:?}"),
        };
        let preview = local
            .preview_merge(&copy, &restored, &RESTORE, UnixSeconds::new(NOW))
            .unwrap();
        assert_eq!(preview.settled, []);
        refused(local.merge(&copy, &restored, &RESTORE, UnixSeconds::new(NOW)));
        assert_eq!(
            (entry().settled, entry().settled_at),
            (AppliedState::Open, None)
        );
        assert_eq!(local.applied([0x56; 16]).unwrap(), None);
        assert_eq!(rows(&local), [raised(served("a.test", 1, 7))]);
    }
}

/// A restore that stops after the merge and runs again merges again with the same rows and the
/// same entries: the merge only raises rows, and the second meets no open entry. The control: the
/// first merge changes the row and settles the open entry.
#[test]
fn a_second_merge_changes_nothing() {
    let (_dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9), served("b.test", 4, 4)]);
    entry(&copy_dir, 0x66, plain(6), NOW - 20, ("open", None));
    let (_ledger_dir, ledger) = ledger();

    let first = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(first.settled.len(), 1);
    assert_eq!(first.rows[0].local, Some(served("a.test", 1, 5).content()));
    let (held, settled) = (rows(&local), settles(&local));
    let second = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW + 60))
        .unwrap();
    assert_eq!(second.settled, []);
    assert!(
        second.rows.iter().all(|row| row.local == Some(row.merged)),
        "{second:?}"
    );
    assert_eq!((rows(&local), settles(&local)), (held, settled));
}

mod expire;
mod spent;

/// Damage the audit row of `id` in `ledger`, so a read of it fails.
fn damage_audit(ledger: &ControlStore, id: u128) {
    let connection = ledger.lock_for_tests();
    connection
        .execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    let changed = connection
        .execute(
            "UPDATE witness_commands SET kind = 'damaged' WHERE command = ?1",
            params![id.to_be_bytes().as_slice()],
        )
        .unwrap();
    assert_eq!(changed, 1);
    connection
        .execute_batch("PRAGMA ignore_check_constraints = OFF")
        .unwrap();
}

/// The audit rows are read before the transaction, and a read that fails counts only where the
/// merge settles its entry. An open entry of the copy that this witness already holds settled
/// merges whatever its audit row holds, as it did when the merge read the row inside its
/// transaction. The control: the same damage on an entry that the merge settles fails the merge,
/// and it changes nothing.
#[test]
fn a_damaged_audit_row_of_an_entry_that_the_merge_leaves_fails_nothing() {
    let (dir, local) = store();
    let (copy_dir, copy) = copy_of(&local);
    let (_ledger_dir, ledger) = ledger();
    let file = copy.file().unwrap();
    entry(&dir, 0x44, plain(4), NOW - 20, ("applied", Some(NOW - 10)));
    entry(&copy_dir, 0x44, plain(4), NOW - 20, ("open", None));
    let audit = received(&ledger, 0x44, &file);
    ledger
        .settle_witness_command(
            audit.command,
            AuditState::Applied,
            UnixSeconds::new(NOW - 5),
        )
        .unwrap();
    damage_audit(&ledger, 0x44);
    assert!(ledger.witness_command(0x44_u128.to_be_bytes()).is_err());

    let merged = local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(merged.settled, []);
    assert_eq!(
        settles(&local),
        [(0x44, AppliedState::Applied, Some(NOW - 10))]
    );

    entry(&copy_dir, 0x55, proven_by(&file), NOW - 20, ("open", None));
    let audit = received(&ledger, 0x55, &file);
    ledger
        .settle_witness_command(
            audit.command,
            AuditState::Applied,
            UnixSeconds::new(NOW - 5),
        )
        .unwrap();
    damage_audit(&ledger, 0x55);
    local
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .expect_err("the entry that the merge settles has a row that does not read");
    assert_eq!(
        settles(&local),
        [(0x44, AppliedState::Applied, Some(NOW - 10))]
    );
}

/// The preview runs in a savepoint that rolls back, so it keeps nothing, also where that rollback
/// fails: the error goes back, and the write around it commits nothing. Break: give the answer of
/// the preview with no rollback, and its rows stay in the witness.
#[test]
fn a_preview_keeps_nothing_also_where_its_rollback_fails() {
    let (_dir, local) = store();
    let (_copy_dir, copy) = copy_of(&local);
    hold(&local, &[served("a.test", 1, 5)]);
    hold(&copy, &[served("a.test", 1, 9), served("b.test", 2, 2)]);
    let before = local.read_all().unwrap();

    crate::witness::tests::FAIL_UNDO.with(|fail| fail.set(true));
    let refused = preview(&local, &copy).unwrap_err().to_string();
    assert!(refused.contains("failed this rollback"), "{refused}");
    assert_eq!(local.read_all().unwrap(), before);

    let previewed = preview(&local, &copy).unwrap();
    assert_eq!(previewed.rows.len(), 2);
    assert_eq!(local.read_all().unwrap(), before);
}
