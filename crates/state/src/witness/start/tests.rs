use super::*;
use crate::witness::tests::{apex, by_hand, served};
use crate::witness::{MAX_QUARANTINE_ROWS, MAX_WITNESS_ROWS, WitnessWrite};
use dns_proto::Serial;

const NOW: i64 = 1_791_374_400;

fn control(dir: &tempfile::TempDir) -> ControlStore {
    ControlStore::open(dir.path()).unwrap()
}

fn start(dir: &tempfile::TempDir) -> WitnessStart {
    SerialWitness::open_at_start(dir.path(), &control(dir), UnixSeconds::new(NOW)).unwrap()
}

/// A store under `dir` with one row of `home.arpa` at W 40, closed again.
fn with_a_row(dir: &tempfile::TempDir) -> [u8; 16] {
    let (store, _) = SerialWitness::open(dir.path()).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
    store.file().unwrap().lineage
}

/// The first start makes the store. A start with no mark then finds it as a first start cut short,
/// and a start with the mark finds it marked, with its rows and its lineage. None of the three
/// marks a lost history or writes the mark of the witness.
#[test]
fn a_first_start_makes_the_store_and_the_mark_tells_the_next_ones_apart() {
    let dir = tempfile::tempdir().unwrap();
    let first = start(&dir);
    assert_eq!(first.found, WitnessFound::First);
    assert_eq!(first.rows, WitnessRows::default());
    let lineage = first.store.file().unwrap().lineage;
    first
        .store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
    drop(first);
    let unmarked = start(&dir);
    assert_eq!(unmarked.found, WitnessFound::Unmarked);
    assert_eq!(unmarked.rows.rows, [served("home.arpa", 40, 40)]);
    drop(unmarked);
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let marked = start(&dir);
    assert_eq!(marked.found, WitnessFound::Marked);
    assert_eq!(marked.rows.rows, [served("home.arpa", 40, 40)]);
    let file = marked.store.file().unwrap();
    assert_eq!((file.lineage, file.history_lost), (lineage, None));
    assert_eq!(
        control(&dir).witness_since().unwrap(),
        Some(UnixSeconds::new(NOW - 10))
    );
}

/// The mark with no store is a lost witness: a new store with a new lineage and the mark of a
/// lost history at the time of the start, and no row. Its control is the same start with the file
/// in place.
#[test]
fn the_mark_with_no_store_makes_a_new_store_with_a_lost_history() {
    let dir = tempfile::tempdir().unwrap();
    let lineage = with_a_row(&dir);
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let kept = start(&dir);
    assert_eq!(kept.found, WitnessFound::Marked);
    drop(kept);
    std::fs::remove_file(dir.path().join(FILE)).unwrap();
    let lost = start(&dir);
    assert_eq!(lost.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(lost.rows, WitnessRows::default());
    let file = lost.store.file().unwrap();
    assert_ne!(file.lineage, lineage);
    assert_eq!(file.history_lost, Some(UnixSeconds::new(NOW)));
    assert!(!dir.path().join(NEW_FILE).exists());
    drop(lost);
    // The mark of a lost history stays at the next start, which finds the store marked.
    let again =
        SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW + 50))
            .unwrap();
    assert_eq!(again.found, WitnessFound::Marked);
    assert_eq!(
        again.store.file().unwrap().history_lost,
        Some(UnixSeconds::new(NOW))
    );
}

/// The `-wal` and the `-shm` of a file that is gone move aside before the new store takes the
/// name, so an old log cannot replay into it. They say that a store existed, so with no mark they
/// are a lost witness too, and the mark comes first. Its control is a start with no file and no
/// side file, which is a first start.
#[test]
fn the_side_files_of_a_lost_store_move_aside() {
    for marked in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        if marked {
            control(&dir)
                .mark_witness_since(UnixSeconds::new(NOW - 10))
                .unwrap();
        }
        let wal = with_suffix(&dir.path().join(FILE), "-wal");
        std::fs::write(&wal, b"an old log").unwrap();
        let lost = start(&dir);
        let moved = dir.path().join(DAMAGED_FILE);
        assert_eq!(
            lost.found,
            WitnessFound::Lost {
                moved: vec![with_suffix(&moved, "-wal")]
            },
            "marked {marked}"
        );
        assert_eq!(
            std::fs::read(with_suffix(&moved, "-wal")).unwrap(),
            b"an old log"
        );
        assert!(!moved.exists(), "no file stood, so none moved");
        assert_eq!(
            lost.store.file().unwrap().history_lost,
            Some(UnixSeconds::new(NOW))
        );
        let mark = control(&dir).witness_since().unwrap();
        assert_eq!(
            mark,
            Some(UnixSeconds::new(if marked { NOW - 10 } else { NOW }))
        );
    }
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(start(&dir).found, WitnessFound::First);
    assert_eq!(control(&dir).witness_since().unwrap(), None);
}

/// A store whose last rows are in its `-wal` alone, as a crash leaves it, reads whole: the start
/// reads the log and moves nothing aside.
#[test]
fn rows_held_in_the_log_alone_read() {
    let source = tempfile::tempdir().unwrap();
    let (store, _) = SerialWitness::open(source.path()).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
    let path = source.path().join(FILE);
    let wal = with_suffix(&path, "-wal");
    assert!(std::fs::metadata(&wal).unwrap().len() > 0);
    // A copy of the file and its log while the store holds them open, as a crash leaves them.
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(&path, dir.path().join(FILE)).unwrap();
    std::fs::copy(&wal, with_suffix(&dir.path().join(FILE), "-wal")).unwrap();
    drop(store);
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let marked = start(&dir);
    assert_eq!(marked.found, WitnessFound::Marked);
    assert_eq!(marked.rows.rows, [served("home.arpa", 40, 40)]);
    assert!(!dir.path().join(DAMAGED_FILE).exists());
}

/// A file that does not read moves aside with its octets, the mark comes first where none stood,
/// and a new store holds the mark of a lost history. A second such file takes the next free name.
/// SQLite drops a `-wal` that it cannot read as it closes the file, so the new store holds
/// nothing of it. A database with no schema is a first start with no mark, and a
/// loss with it.
#[test]
fn a_file_that_does_not_read_moves_aside_and_the_history_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let garbage = vec![0x5a_u8; 8192];
    std::fs::write(&path, &garbage).unwrap();
    std::fs::write(with_suffix(&path, "-wal"), b"its log").unwrap();
    let damaged = start(&dir);
    let moved = dir.path().join(DAMAGED_FILE);
    let WitnessFound::Damaged {
        moved: found,
        problem,
    } = &damaged.found
    else {
        panic!("{:?}", damaged.found);
    };
    assert_eq!(found, std::slice::from_ref(&moved));
    assert!(!problem.is_empty());
    assert_eq!(std::fs::read(&moved).unwrap(), garbage);
    assert_eq!(
        damaged.store.file().unwrap().history_lost,
        Some(UnixSeconds::new(NOW))
    );
    assert_eq!(damaged.rows, WitnessRows::default());
    assert_eq!(
        control(&dir).witness_since().unwrap(),
        Some(UnixSeconds::new(NOW))
    );
    drop(damaged);
    std::fs::write(&path, &garbage).unwrap();
    let second =
        SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW + 1))
            .unwrap();
    assert!(matches!(
        &second.found,
        WitnessFound::Damaged { moved, .. } if moved == &[dir.path().join(format!("{DAMAGED_FILE}.2"))]
    ));
    assert_eq!(
        control(&dir).witness_since().unwrap(),
        Some(UnixSeconds::new(NOW))
    );
    drop(second);

    // A database with no schema: a first start without the mark.
    let empty = tempfile::tempdir().unwrap();
    std::fs::write(empty.path().join(FILE), b"").unwrap();
    assert_eq!(start(&empty).found, WitnessFound::First);
    // And a loss with it.
    let marked = tempfile::tempdir().unwrap();
    std::fs::write(marked.path().join(FILE), b"").unwrap();
    control(&marked)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let lost = start(&marked);
    assert_eq!(
        lost.found,
        WitnessFound::Lost {
            moved: vec![marked.path().join(DAMAGED_FILE)]
        }
    );
    assert_eq!(
        lost.store.file().unwrap().history_lost,
        Some(UnixSeconds::new(NOW))
    );
}

/// A store that opens and does not read whole is damaged too: one with no store row, one with an
/// apex in capitals, which can hide the row of a name, one with no table of its schema, and one
/// that lacks a column. Each moves aside, with its rows kept in the file aside.
#[test]
fn a_store_that_does_not_read_whole_is_damaged() {
    for edit in [
        "DELETE FROM store",
        "UPDATE witness SET apex = x'04484f4d45046172706100'",
        "DROP TABLE applied",
        "ALTER TABLE witness DROP COLUMN zone_id",
    ] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        by_hand(&dir).execute_batch(edit).unwrap();
        let damaged = start(&dir);
        let WitnessFound::Damaged { moved, problem } = &damaged.found else {
            panic!("{edit}: {:?}", damaged.found);
        };
        assert!(
            problem.contains("row") || problem.contains("schema"),
            "{edit}: {problem}"
        );
        assert_eq!(damaged.rows, WitnessRows::default(), "{edit}");
        let aside = Connection::open(&moved[0]).unwrap();
        let rows: i64 = aside
            .query_row("SELECT COUNT(*) FROM witness", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "{edit}");
    }
}

/// A new store that a crash left under its temporary name is no store: a start deletes it and
/// makes the store again, so a row put there never reads.
#[test]
fn a_new_store_that_a_crash_left_is_made_again() {
    let dir = tempfile::tempdir().unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let other = tempfile::tempdir().unwrap();
    with_a_row(&other);
    std::fs::copy(other.path().join(FILE), dir.path().join(NEW_FILE)).unwrap();
    let lost = start(&dir);
    assert_eq!(lost.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(lost.rows, WitnessRows::default());
    assert_eq!(
        lost.store.file().unwrap().history_lost,
        Some(UnixSeconds::new(NOW))
    );
    assert!(!dir.path().join(NEW_FILE).exists());
}

/// A file that cannot be read for a cause that is no damage moves nothing, and writes no mark:
/// a schema of a newer build. The start is refused, and the history stays where it was.
#[test]
fn an_error_that_is_no_damage_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir)
        .execute_batch("INSERT INTO schema_version (version) VALUES (99)")
        .unwrap();
    let refused = SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW))
        .unwrap_err();
    assert!(
        matches!(refused, StoreError::SchemaFromTheFuture { found: 99, .. }),
        "{refused}"
    );
    assert!(dir.path().join(FILE).exists());
    assert!(!dir.path().join(DAMAGED_FILE).exists());
    assert_eq!(control(&dir).witness_since().unwrap(), None);
}

/// The hook of a hand edit writes a row past the bound, which the read gives apart.
#[test]
fn a_row_written_as_is_can_lie_past_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = SerialWitness::open(dir.path()).unwrap();
    let mut past = served("home.arpa", 1, 1);
    past.serial = Serial::new(1 + (1 << 31));
    store.write_row_as_is(&past).unwrap();
    let read = store.read_all().unwrap();
    assert!(read.rows.is_empty());
    assert_eq!(read.past_bound.len(), 1);
    assert_eq!(read.past_bound[0].apex, apex("home.arpa"));
}

/// A store whose pages are damaged inside, behind a first page that reads, is damaged, and so is a
/// store with a row that breaks a check of its table, which the integrity check finds before a
/// read of the rows meets it.
#[test]
fn a_store_damaged_inside_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (store, _) = SerialWitness::open(dir.path()).unwrap();
        let writes: Vec<WitnessWrite> = (0..2000)
            .map(|n| WitnessWrite::Serve(served(&format!("zone{n}.home.arpa"), 40, 40)))
            .collect();
        store.record(&writes).unwrap();
    }
    let path = dir.path().join(FILE);
    let mut octets = std::fs::read(&path).unwrap();
    assert!(octets.len() > 16 * 4096, "{}", octets.len());
    // Pages 6 to 9 of 4096 octets, inside the rows and their index.
    octets[5 * 4096..9 * 4096].fill(0x77);
    std::fs::write(&path, &octets).unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let damaged = start(&dir);
    assert!(
        matches!(damaged.found, WitnessFound::Damaged { .. }),
        "{:?}",
        damaged.found
    );

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir)
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE witness SET state = 'served, maybe'",
        )
        .unwrap();
    let damaged = start(&dir);
    let WitnessFound::Damaged { problem, .. } = &damaged.found else {
        panic!("{:?}", damaged.found);
    };
    assert!(problem.contains("integrity check"), "{problem}");
}

/// An index that no longer matches its table passes the quick check and fails the integrity
/// check, so the start reads the file as damaged. A read through such an index can miss a row.
#[test]
fn an_index_that_differs_from_its_table_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    {
        let hand = by_hand(&dir);
        hand.execute_batch(
            "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
               VALUES (randomblob(16), randomblob(16), randomblob(32), 5, 'applied', 7),
                      (randomblob(16), randomblob(16), randomblob(32), 9, 'failed', 3);
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET sql = 'CREATE INDEX applied_by_settle ON applied (at)'
               WHERE name = 'applied_by_settle';",
        )
        .unwrap();
    }
    let quick: String = by_hand(&dir)
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(quick, "ok", "the fixture passes the quick check");
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let damaged = start(&dir);
    let WitnessFound::Damaged { problem, .. } = &damaged.found else {
        panic!("{:?}", damaged.found);
    };
    assert!(problem.contains("integrity check"), "{problem}");
}

/// A file of more rows than any write makes is damaged, and its read stops one row past the
/// limit. Its control is a file at the limit, which reads.
#[test]
fn a_file_past_the_limit_of_rows_is_damaged() {
    for (rows, damaged) in [(MAX_WITNESS_ROWS, false), (MAX_WITNESS_ROWS + 1, true)] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        by_hand(&dir)
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                   zone_id, served_at)
                 SELECT CAST(x'07' || CAST(printf('z%06d', i) AS BLOB) || x'00' AS BLOB),
                   printf('z%06d.', i), 1, 1, NULL, 1, 'served', NULL, 0 FROM n",
                rusqlite::params![i64::try_from(rows - 1).unwrap()],
            )
            .unwrap();
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        assert_eq!(
            matches!(found.found, WitnessFound::Damaged { .. }),
            damaged,
            "{rows}: {:?}",
            found.found
        );
        if !damaged {
            assert_eq!(found.rows.rows.len(), rows);
        }
    }
}

/// A schema version that is no number is damage, and not a refusal to open.
#[test]
fn a_schema_version_that_is_no_number_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir)
        .execute_batch("INSERT INTO schema_version (version) VALUES ('two')")
        .unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let damaged = start(&dir);
    let WitnessFound::Damaged { problem, .. } = &damaged.found else {
        panic!("{:?}", damaged.found);
    };
    assert!(problem.contains("schema version"), "{problem}");
}

/// A file of the first migration reads, and the open brings it to the schema of this build: the
/// check of the columns runs after the migrations. A file of the first migration with a column
/// gone is damaged.
#[test]
fn a_file_of_the_first_migration_reads_and_a_gap_in_it_is_damage() {
    for drop_column in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        {
            let hand = by_hand(&dir);
            hand.execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
                 INSERT INTO schema_version (version) VALUES (1);",
            )
            .unwrap();
            hand.execute_batch(MIGRATIONS[0].statements).unwrap();
            hand.execute(
                "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                   zone_id, served_at)
                 VALUES (?1, 'home.arpa.', 40, 40, NULL, 1, 'served', NULL, 0)",
                rusqlite::params![apex("home.arpa")],
            )
            .unwrap();
            if drop_column {
                hand.execute_batch("ALTER TABLE witness DROP COLUMN zone_id")
                    .unwrap();
            }
        }
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        match drop_column {
            false => {
                assert_eq!(found.found, WitnessFound::Marked);
                assert_eq!(found.rows.rows.len(), 1);
                assert!(found.store.applied([0; 16]).unwrap().is_none());
            }
            true => assert!(
                matches!(found.found, WitnessFound::Damaged { .. }),
                "{:?}",
                found.found
            ),
        }
    }
}

/// A state root under a linked directory makes the store again after a loss: the read back of the
/// new store takes the path with no link, as every open does.
#[test]
fn a_lost_store_under_a_linked_directory_is_made_again() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let linked = dir.path().join("linked");
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    let control = ControlStore::open(&linked).unwrap();
    control
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let lost = SerialWitness::open_at_start(&linked, &control, UnixSeconds::new(NOW)).unwrap();
    assert_eq!(lost.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(
        lost.store.file().unwrap().history_lost,
        Some(UnixSeconds::new(NOW))
    );
}

/// A crash at each step of the remake of a damaged file: the error names the step and each file
/// moved aside by then. The file moves before its log, so the file never stands under its name
/// without it. The next start ends the same remake, and reports each file of the group, those
/// that the first start moved too: one group aside under one name, with the file, its `-wal` and
/// its `-shm`, no record of the name and no new store left, and a store with the mark of a lost
/// history.
#[test]
fn a_crash_at_each_step_of_a_remake_ends_at_the_next_start() {
    let steps = [
        (Step::Chosen, 0),
        (Step::File, 1),
        (Step::Wal, 2),
        (Step::Shm, 3),
        (Step::Built, 3),
        (Step::Renamed, 3),
        (Step::Opened, 3),
    ];
    for (step, moved_by_then) in steps {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let garbage = vec![0x5a_u8; 8192];
        std::fs::write(&path, &garbage).unwrap();
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        // A -wal and a -shm beside the file at the moves, which the probe of a damaged file would
        // drop.
        let sides_beside = |path: PathBuf| {
            move || {
                if path.exists() {
                    std::fs::write(with_suffix(&path, "-wal"), b"its log").unwrap();
                    std::fs::write(with_suffix(&path, "-shm"), b"its index").unwrap();
                }
            }
        };
        BEFORE_MOVE
            .with(|before| *before.borrow_mut() = Some(Box::new(sides_beside(path.clone()))));
        STOP_AFTER.with(|stop| stop.set(Some(step)));
        let error = SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW))
            .unwrap_err();
        let aside = dir.path().join(DAMAGED_FILE);
        let StoreError::WitnessRemake {
            step: label, moved, ..
        } = &error
        else {
            panic!("{step:?}: {error}");
        };
        assert_eq!(*label, step.label(), "{step:?}");
        assert_eq!(moved.len(), moved_by_then, "{step:?}: {moved:?}");
        assert_eq!(
            moved.first(),
            (moved_by_then > 0).then_some(&aside),
            "{step:?}"
        );
        assert!(error.to_string().contains("moved"), "{step:?}: {error}");
        // The original file never stands under its name without its log.
        if std::fs::read(&path).is_ok_and(|octets| octets == garbage) {
            assert!(with_suffix(&path, "-wal").exists(), "{step:?}");
        }

        BEFORE_MOVE
            .with(|before| *before.borrow_mut() = Some(Box::new(sides_beside(path.clone()))));
        let ended = start(&dir);
        BEFORE_MOVE.with(|before| before.borrow_mut().take());
        let reported = match &ended.found {
            WitnessFound::Lost { moved } | WitnessFound::Damaged { moved, .. } => moved.clone(),
            found => panic!("{step:?}: {found:?}"),
        };
        assert_eq!(reported, sides(&aside), "{step:?}");
        assert!(
            ended.store.file().unwrap().history_lost.is_some(),
            "{step:?}"
        );
        assert_eq!(std::fs::read(&aside).unwrap(), garbage, "{step:?}");
        assert_eq!(
            std::fs::read(with_suffix(&aside, "-wal")).unwrap(),
            b"its log",
            "{step:?}"
        );
        assert_eq!(
            std::fs::read(with_suffix(&aside, "-shm")).unwrap(),
            b"its index",
            "{step:?}"
        );
        let second = dir.path().join(format!("{DAMAGED_FILE}.2"));
        for side in sides(&second) {
            assert!(!side.exists(), "{step:?}: {}", side.display());
        }
        assert!(!dir.path().join(ASIDE_FILE).exists(), "{step:?}");
        assert!(!dir.path().join(NEW_FILE).exists(), "{step:?}");
    }
}

/// A record of a name aside whose place is taken is stale, and a new name serves: no move takes a
/// name that stands, and no stale record stops a start.
#[test]
fn a_stale_record_of_a_name_aside_gives_way() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(DAMAGED_FILE), b"an older loss").unwrap();
    std::fs::write(dir.path().join(ASIDE_FILE), DAMAGED_FILE).unwrap();
    std::fs::write(dir.path().join(FILE), vec![0x5a_u8; 8192]).unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let damaged = start(&dir);
    let second = dir.path().join(format!("{DAMAGED_FILE}.2"));
    assert!(
        matches!(&damaged.found, WitnessFound::Damaged { moved, .. } if moved == std::slice::from_ref(&second)),
        "{:?}",
        damaged.found
    );
    assert_eq!(
        std::fs::read(dir.path().join(DAMAGED_FILE)).unwrap(),
        b"an older loss"
    );
    assert!(!dir.path().join(ASIDE_FILE).exists());
}

/// A file larger than the limits of its rows and entries allow is damage, read with no integrity
/// check, so the check of a start has a bound. Its control is the same store at its size.
#[test]
fn a_file_past_the_limit_of_its_size_is_damaged() {
    for grown in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        if grown {
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.path().join(FILE))
                .unwrap()
                .set_len(MAX_FILE_BYTES + 1)
                .unwrap();
        }
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        match grown {
            false => assert_eq!(found.found, WitnessFound::Marked),
            true => {
                let WitnessFound::Damaged { problem, .. } = &found.found else {
                    panic!("{:?}", found.found);
                };
                assert!(problem.contains("octets"), "{problem}");
            }
        }
    }
}

/// A file of the second migration opens marked: the open brings it to the last migration before the
/// check of the schema, so its row reads with no EXPIRE and no mark of a spent history, and its
/// quarantine is empty. The controls: the same file with the table `applied` of the second
/// migration gone is damaged, so the check reads the schema after the migration, and with the table
/// `witness` gone it is damaged too, though migration 3 fails on it.
#[test]
fn a_file_of_the_second_migration_opens_marked_with_the_last() {
    for drop in [None, Some("applied"), Some("witness")] {
        let dir = tempfile::tempdir().unwrap();
        {
            let (hand, before) = open_versioned(
                &dir.path().join(FILE),
                Durability::Flush,
                crate::open::Freed::Left,
                &MIGRATIONS[..2],
            )
            .unwrap();
            assert_eq!(before, 0);
            hand.execute(
                "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                   zone_id, served_at)
                 VALUES (?1, 'home.arpa.', 40, 40, zeroblob(32), 1, 'served', NULL, 0)",
                rusqlite::params![apex("home.arpa")],
            )
            .unwrap();
            if let Some(table) = drop {
                hand.execute_batch(&format!("DROP TABLE {table}")).unwrap();
            }
        }
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        if let Some(table) = drop {
            // With `witness` gone, migration 3 itself fails on the schema.
            let WitnessFound::Damaged { problem, .. } = &found.found else {
                panic!("{table}: {:?}", found.found);
            };
            let said = match table {
                "witness" => "migration to version 3",
                _ => "missing",
            };
            assert!(problem.contains(said), "{table}: {problem}");
            continue;
        }
        assert_eq!(found.found, WitnessFound::Marked);
        assert_eq!(found.rows.rows.len(), 1);
        assert_eq!(found.rows.rows[0].max_expire, None);
        assert_eq!(found.rows.rows[0].spent_at, None);
        assert_eq!(found.rows.quarantine, []);
        let version: u32 = by_hand(&dir)
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, 6);
    }
}

/// A file of the fifth migration opens at the sixth: each quarantine row holds every
/// serial, because no write before it recorded the old serials, and the marks of the table
/// `uncovered` stay. The control: a reset after the open of a covered row writes its own serials.
/// Break: a default of one serial for the columns, and the row holds 1.
#[test]
fn a_file_of_the_fifth_migration_holds_every_old_serial() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (hand, _) = open_versioned(
            &dir.path().join(FILE),
            Durability::Flush,
            crate::open::Freed::Left,
            &MIGRATIONS[..5],
        )
        .unwrap();
        for name in ["home.arpa", "lab.arpa"] {
            hand.execute(
                "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
                   zone_id, served_at)
                 VALUES (?1, ?2, 40, 41, zeroblob(32), 1, 'served', NULL, 0)",
                rusqlite::params![apex(name), format!("{name}.")],
            )
            .unwrap();
        }
        hand.execute(
            "INSERT INTO quarantine (apex, name, until, max_expire, command)
             VALUES (?1, 'home.arpa.', ?2, 604800, zeroblob(16))",
            rusqlite::params![apex("home.arpa"), NOW + 100],
        )
        .unwrap();
        hand.execute(
            "INSERT INTO uncovered (apex) VALUES (?1)",
            rusqlite::params![apex("home.arpa")],
        )
        .unwrap();
    }
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let found = start(&dir);
    assert_eq!(found.rows.quarantine.len(), 1);
    assert_eq!(
        found.rows.quarantine[0].old,
        crate::witness::OldSerials::EVERY
    );
    assert_eq!(found.rows.uncovered, [apex("home.arpa")]);
    crate::witness::tests::audited(
        &found.store,
        &[WitnessWrite::Reset {
            apex: apex("lab.arpa"),
        }],
    )
    .unwrap();
    let read = found.store.read_all().unwrap();
    let lab = read
        .quarantine
        .iter()
        .find(|row| row.apex == apex("lab.arpa"));
    assert_eq!(
        lab.map(|row| row.old),
        Some(crate::witness::OldSerials::new(
            Serial::new(40),
            Serial::new(41)
        ))
    );
}

/// A file of the fourth migration opens at the fifth: each witness row that stood is
/// uncovered, because a build before it pruned quarantine rows at their deadline. The controls: an
/// apex of a quarantine row with no witness row is not, and a row that a serve writes after the
/// migration is not either. Break: fill the table from the quarantine rows, and the cases swap.
#[test]
fn a_file_of_the_fourth_migration_opens_with_its_rows_uncovered() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (hand, before) = open_versioned(
            &dir.path().join(FILE),
            Durability::Flush,
            crate::open::Freed::Left,
            &MIGRATIONS[..4],
        )
        .unwrap();
        assert_eq!(before, 0);
        hand.execute(
            "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
               zone_id, served_at)
             VALUES (?1, 'home.arpa.', 40, 40, zeroblob(32), 1, 'served', NULL, 0)",
            rusqlite::params![apex("home.arpa")],
        )
        .unwrap();
        hand.execute(
            "INSERT INTO quarantine (apex, name, until, max_expire, command)
             VALUES (?1, 'gone.arpa.', ?2, 604800, zeroblob(16))",
            rusqlite::params![apex("gone.arpa"), NOW + 100],
        )
        .unwrap();
    }
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let found = start(&dir);
    assert_eq!(found.found, WitnessFound::Marked);
    assert_eq!(found.rows.uncovered, [apex("home.arpa")]);
    found
        .store
        .record(&[WitnessWrite::Serve(served("other.arpa", 7, 7))])
        .unwrap();
    assert_eq!(
        found.store.read_all().unwrap().uncovered,
        [apex("home.arpa")]
    );
}

/// A quarantine of more rows than any write makes is damaged, as a witness of more rows is. Each
/// table has its limit, so a full witness beside a full quarantine of other apexes reads.
/// The control: a quarantine at the limit beside that witness reads.
#[test]
fn a_quarantine_past_the_limit_of_rows_is_damaged() {
    for (rows, damaged) in [
        (MAX_QUARANTINE_ROWS, false),
        (MAX_QUARANTINE_ROWS + 1, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        let fill = |table: &str, columns: &str, values: &str, rows: usize| {
            by_hand(&dir)
                .execute(
                    &format!(
                        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                         INSERT INTO {table} ({columns})
                         SELECT CAST(x'07' || CAST(printf('{values}%06d', i) AS BLOB) || x'00'
                           AS BLOB), printf('{values}%06d.', i), {rest} FROM n",
                        rest = if table == "witness" {
                            "1, 1, NULL, 1, 'served', NULL, 0"
                        } else {
                            "10, NULL, zeroblob(16)"
                        },
                    ),
                    rusqlite::params![i64::try_from(rows).unwrap()],
                )
                .unwrap();
        };
        fill(
            "witness",
            "apex, name, first, serial, digest, digest_version, state, zone_id, served_at",
            "w",
            MAX_WITNESS_ROWS - 1,
        );
        fill(
            "quarantine",
            "apex, name, until, max_expire, command",
            "z",
            rows,
        );
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        assert_eq!(
            matches!(found.found, WitnessFound::Damaged { .. }),
            damaged,
            "{rows}: {:?}",
            found.found
        );
        if !damaged {
            assert_eq!(found.rows.rows.len(), MAX_WITNESS_ROWS);
            assert_eq!(found.rows.quarantine.len(), rows);
        }
    }
}

/// A file whose quarantine lacks its column `name` is damaged: the check of the schema reads each
/// column that a write writes. The control: the whole table reads.
#[test]
fn a_quarantine_with_a_column_gone_is_damaged() {
    for drop_name in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        if drop_name {
            by_hand(&dir)
                .execute_batch("ALTER TABLE quarantine DROP COLUMN name")
                .unwrap();
        }
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let found = start(&dir);
        match drop_name {
            false => assert_eq!(found.found, WitnessFound::Marked),
            true => {
                let WitnessFound::Damaged { problem, .. } = &found.found else {
                    panic!("{:?}", found.found);
                };
                assert!(problem.contains("name"), "{problem}");
            }
        }
    }
}
