//! The witness at a start, as the step of the state file decides it, and the look with no writer.

use super::*;
use crate::ControlStore;
use crate::Vouch;
use crate::witness::tests::{apex, by_hand, served};
use crate::witness::{MAX_WITNESS_ROWS, WitnessWrite};
use sqlite_base::part::SCHEMA_PARTS;
use tadoru_core::UnixSeconds;

const NOW: i64 = 1_791_374_400;

fn control(dir: &tempfile::TempDir) -> ControlStore {
    crate::state_file::testing::control(dir.path()).unwrap()
}

/// The step of the state file at a start, then what it decided of the witness.
fn start(dir: &tempfile::TempDir) -> WitnessStart {
    let mut opened = crate::state_file::open_at_start(dir.path(), &mut |_| {}).unwrap();
    opened.witness(&control(dir)).unwrap()
}

/// Write the mark `witness_since` into the ledger of `dir`.
fn mark(dir: &tempfile::TempDir) {
    control(dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
}

/// A part under `dir` with one row of `home.arpa` at W 40, closed again: its lineage.
fn with_a_row(dir: &tempfile::TempDir) -> [u8; 16] {
    let store = crate::state_file::testing::witness(dir.path()).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
    store.file().unwrap().lineage
}

/// Drop the part `serials` from the state file of `dir` by hand, as a file of an earlier build of
/// this one held none.
fn no_part(dir: &tempfile::TempDir) {
    let mut statements = String::from("BEGIN;");
    for table in Part::Serials.tables() {
        statements.push_str(&format!("DROP TABLE IF EXISTS \"{table}\";"));
    }
    statements.push_str(&format!(
        "DELETE FROM {SCHEMA_PARTS} WHERE part = 'serials'; COMMIT;"
    ));
    by_hand(dir).execute_batch(&statements).unwrap();
}

/// The part `serials` of the state file of `dir` made again by hand at the first `steps` steps.
fn part_at(dir: &tempfile::TempDir, steps: usize) {
    no_part(dir);
    let path = dir.path().join(part::FILE);
    let connection = by_hand(dir);
    part::migrate_part(&connection, &path, Part::Serials, &MIGRATIONS[..steps]).unwrap();
}

/// The version of the part `serials` in the file of `dir`, read by hand.
fn version(dir: &tempfile::TempDir) -> Option<u32> {
    by_hand(dir)
        .query_row(
            &format!("SELECT version FROM {SCHEMA_PARTS} WHERE part = 'serials'"),
            [],
            |row| row.get(0),
        )
        .ok()
}

/// Each name under `dir` and the bytes of each file.
fn bytes_of(dir: &tempfile::TempDir) -> Vec<(String, Vec<u8>)> {
    let mut names: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let bytes = match entry.file_type().unwrap().is_file() {
                true => std::fs::read(entry.path()).unwrap(),
                false => Vec::new(),
            };
            (entry.file_name().to_string_lossy().into_owned(), bytes)
        })
        .collect();
    names.sort();
    names
}

/// The first start makes the part. A start with no mark then finds it as a first start cut short,
/// and a start with the mark finds it marked, with its rows and its lineage. None of the three
/// marks a lost history or writes the mark of the witness.
#[test]
fn a_first_start_makes_the_part_and_the_mark_tells_the_next_ones_apart() {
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
    mark(&dir);
    let marked = start(&dir);
    assert_eq!(marked.found, WitnessFound::Marked);
    assert_eq!(marked.rows.rows, [served("home.arpa", 40, 40)]);
    let file = marked.store.file().unwrap();
    assert_eq!((file.lineage, file.history_lost), (lineage, None));
    assert_eq!(
        control(&dir).witness_since().unwrap(),
        Some(UnixSeconds::new(NOW - 10))
    );
    assert!(
        !dir.path().join(crate::older_build::SERIALS).exists(),
        "no file of an older build"
    );
}

/// Leave the sign of a root that a server ran on, its `generations/current`, so a start that finds
/// no state file reads it as lost.
fn ran_here(dir: &tempfile::TempDir) {
    let current = dir.path().join("generations/current");
    std::fs::create_dir_all(current.parent().unwrap()).unwrap();
    std::fs::write(current, "1\n").unwrap();
}

/// The rows of a part with no row: where its history was lost, the facts of the signing were lost
/// at the same time.
fn no_row(store: &SerialWitness) -> WitnessRows {
    WitnessRows {
        signing: Box::new(crate::SigningRows {
            lost: store.file().unwrap().history_lost,
            ..crate::SigningRows::default()
        }),
        ..WitnessRows::default()
    }
}

/// No state file on a root that a server ran on, here with its `generations/current`, is a lost
/// witness: the part comes with a new lineage and the mark of a lost history from the first commit
/// of its file, and no row, and the ledger with the mark `witness_since`. The mark stays at the
/// next start, which finds the part marked. The control: a root with no sign of a start is a first
/// start. Break: make the part with no mark where the root shows a start.
#[test]
fn no_state_file_beside_the_mark_makes_the_part_with_a_lost_history() {
    let dir = tempfile::tempdir().unwrap();
    let lineage = with_a_row(&dir);
    mark(&dir);
    assert_eq!(start(&dir).found, WitnessFound::Marked);
    std::fs::remove_file(dir.path().join(part::FILE)).unwrap();
    ran_here(&dir);
    let lost = start(&dir);
    assert_eq!(lost.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(lost.rows, no_row(&lost.store));
    let file = lost.store.file().unwrap();
    assert_ne!(file.lineage, lineage);
    let at = file.history_lost.expect("the mark of a lost history");
    drop(lost);
    let again = start(&dir);
    assert_eq!(again.found, WitnessFound::Marked);
    assert_eq!(again.store.file().unwrap().history_lost, Some(at));

    let first = tempfile::tempdir().unwrap();
    assert_eq!(start(&first).found, WitnessFound::First);
    assert_eq!(control(&first).witness_since().unwrap(), None);
}

/// A state file with no part `serials` beside the mark is a lost witness too: the step makes the
/// part with the mark in a new file, which it publishes whole, and the accounts stay. With no mark,
/// it makes the part in place, as a first start. Break: make the part in place beside the mark.
#[test]
fn a_state_file_with_no_part_beside_the_mark_makes_the_part_with_a_lost_history() {
    for marked in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        drop(crate::state_file::testing::command_store(dir.path()).unwrap());
        no_part(&dir);
        if marked {
            mark(&dir);
        }
        let inode = std::os::unix::fs::MetadataExt::ino(
            &std::fs::metadata(dir.path().join(part::FILE)).unwrap(),
        );
        let found = start(&dir);
        let now = std::os::unix::fs::MetadataExt::ino(
            &std::fs::metadata(dir.path().join(part::FILE)).unwrap(),
        );
        match marked {
            true => {
                assert!(
                    matches!(&found.found, WitnessFound::Lost { moved } if !moved.is_empty()),
                    "{:?}",
                    found.found
                );
                assert!(found.store.file().unwrap().history_lost.is_some());
                assert_ne!(inode, now, "a new file took the place of the old one");
            }
            false => {
                assert_eq!(found.found, WitnessFound::First);
                assert_eq!(found.store.file().unwrap().history_lost, None);
                assert_eq!(inode, now, "the part is made in place");
            }
        }
        assert_eq!(found.rows, no_row(&found.store), "marked {marked}");
        assert_eq!(found.rows.signing.lost.is_some(), marked);
    }
}

/// A stop after the publication of the new file with the part and before the start of the witness
/// still reads as lost at the next start: the part holds the mark of a lost history from the first
/// commit of its file. Break: write the mark of a lost history after the publication.
#[test]
fn a_stop_after_the_publication_of_a_lost_witness_still_reads_lost() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    mark(&dir);
    std::fs::remove_file(dir.path().join(part::FILE)).unwrap();
    ran_here(&dir);
    // The step publishes the new file, and the process stops before the witness opens.
    drop(crate::state_file::open_at_start(dir.path(), &mut |_| {}).unwrap());
    let next = start(&dir);
    assert_eq!(next.found, WitnessFound::Marked);
    assert!(next.store.file().unwrap().history_lost.is_some());
    assert_eq!(next.rows, no_row(&next.store));
}

/// A part with the mark of a lost history and no mark `witness_since` beside it is a lost witness:
/// the start writes the mark and seeds nothing. Break: read it as `Unmarked`.
#[test]
fn a_part_with_the_mark_of_a_loss_and_no_mark_reads_lost() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir)
        .execute("UPDATE store SET history_lost = ?1", [NOW - 100])
        .unwrap();
    let found = start(&dir);
    assert_eq!(found.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(found.rows.rows, [served("home.arpa", 40, 40)]);
}

/// The side files of a state file that is gone say that a file stood, so they are a lost witness:
/// they move aside before the new file takes the name, so an old log cannot replay into it. The
/// control: no file and no side file is a first start.
#[test]
fn the_side_files_of_a_lost_state_file_read_lost() {
    for side in ["-wal", "-shm", "-journal"] {
        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().join(format!("{}{side}", part::FILE));
        std::fs::write(&name, b"an old side file").unwrap();
        let lost = start(&dir);
        assert!(
            matches!(lost.found, WitnessFound::Lost { .. }),
            "{side}: {:?}",
            lost.found
        );
        assert!(lost.store.file().unwrap().history_lost.is_some(), "{side}");
        assert!(
            control(&dir).witness_since().unwrap().is_some(),
            "{side}: the ledger holds the mark"
        );
        assert_ne!(
            std::fs::read(&name).ok().as_deref(),
            Some(b"an old side file".as_slice()),
            "{side}: the old side file went aside"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(start(&dir).found, WitnessFound::First);
}

/// A part that does not read is damaged: one with no store row, one with an apex in capitals,
/// which can hide the row of a name, one with no table of its schema, and one that lacks a
/// column. The salvage makes it again with the mark of a lost history in a new file, and the old
/// file goes aside with its rows. Breaks: skip the check of the structure of `serials`. Make the
/// part with no mark.
#[test]
fn a_part_that_does_not_read_whole_is_damaged() {
    for edit in [
        "DELETE FROM store",
        "UPDATE witness SET apex = x'04484f4d45046172706100'",
        "DROP TABLE applied",
        "ALTER TABLE witness DROP COLUMN zone_id",
    ] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        let accounts = crate::state_file::testing::command_store(dir.path()).unwrap();
        accounts
            .create_account(
                "alice",
                tadoru_core::Role::Admin,
                None,
                Some("$argon2id$v=19$m=19456,t=2,p=1$held"),
                Vouch::Host,
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap()
            .unwrap();
        drop(accounts);
        mark(&dir);
        by_hand(&dir).execute_batch(edit).unwrap();
        let damaged = start(&dir);
        let kept = crate::state_file::testing::command_store(dir.path()).unwrap();
        assert!(
            kept.accounts()
                .unwrap()
                .iter()
                .any(|account| account.name == "alice"),
            "{edit}: the accounts stay"
        );
        drop(kept);
        let WitnessFound::Damaged { moved, problem } = &damaged.found else {
            panic!("{edit}: {:?}", damaged.found);
        };
        assert!(!problem.is_empty(), "{edit}");
        assert_eq!(damaged.rows, no_row(&damaged.store), "{edit}");
        assert!(
            damaged.store.file().unwrap().history_lost.is_some(),
            "{edit}"
        );
        let file = moved
            .iter()
            .find(|path| path.to_string_lossy().ends_with(".damaged"))
            .unwrap_or_else(|| panic!("{edit}: {moved:?}"));
        let aside = rusqlite::Connection::open(file).unwrap();
        let rows: i64 = aside
            .query_row("SELECT COUNT(*) FROM witness", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1, "{edit}");
    }
}

/// An index that no longer matches its table passes the quick check and fails the integrity
/// check, so the start reads the part as damaged. A read through such an index can miss a row.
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
    mark(&dir);
    let damaged = start(&dir);
    assert!(
        matches!(damaged.found, WitnessFound::Damaged { .. }),
        "{:?}",
        damaged.found
    );
}

/// A part of more rows than any write makes is damaged. Its control is a part at the limit, which
/// reads.
#[test]
fn a_part_past_the_limit_of_rows_is_damaged() {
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
        mark(&dir);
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

/// A salvage for damaged times keeps every row of the witness, with its lineage, its mark and the
/// five tables. Break: make the witness again on every salvage.
#[test]
fn a_salvage_for_damaged_times_keeps_the_witness() {
    let dir = tempfile::tempdir().unwrap();
    let lineage = with_a_row(&dir);
    by_hand(&dir)
        .execute("UPDATE store SET history_lost = ?1", [NOW - 100])
        .unwrap();
    mark(&dir);
    crate::record_times::tests::written(dir.path());
    crate::record_times::tests::unchecked(dir.path(), "UPDATE times SET off = 2");
    let mut opened = crate::state_file::open_at_start(dir.path(), &mut |_| {}).unwrap();
    assert!(
        matches!(
            opened.record_times().unwrap().found,
            crate::record_times::TimesFound::Damaged { .. }
        ),
        "the times were salvaged"
    );
    let kept = opened.witness(&control(&dir)).unwrap();
    assert_eq!(kept.found, WitnessFound::Marked);
    assert_eq!(kept.rows.rows, [served("home.arpa", 40, 40)]);
    let file = kept.store.file().unwrap();
    assert_eq!(
        (file.lineage, file.history_lost),
        (lineage, Some(UnixSeconds::new(NOW - 100)))
    );
    kept.store.check_schema().unwrap();
}

/// The refusal of the step on the state root of `dir`, and that it came before any counted open of
/// the file with a writer: as an administrator, the open of the checks, or of a part.
fn refused_with_no_writer(dir: &std::path::Path) -> crate::state_file::StateFileError {
    let counted = crate::state_file::writer_opens_counted();
    let refused = crate::state_file::open_at_start(dir, &mut |_| {})
        .map(drop)
        .unwrap_err();
    assert_eq!(
        crate::state_file::writer_opens_counted(),
        counted,
        "the step refused before any open of the file as an administrator or of a part: {refused}"
    );
    refused
}

/// A part past the build, beside healthy times, refuses the start before any writer opens the file:
/// no open as an administrator or of a part, and no byte of the file changes. Breaks, each of which
/// fails it: skip `later_refused`, so the open of the checks as an administrator comes first; take a
/// part past the build as damage; open the file as an administrator before `later_refused`; open
/// the part `serials` with `open_part` before `later_refused`.
#[test]
fn a_part_past_the_build_beside_healthy_times_refuses_with_no_writer() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    crate::record_times::tests::written(dir.path());
    by_hand(&dir)
        .execute_batch(&format!(
            "UPDATE {SCHEMA_PARTS} SET version = 99 WHERE part = 'serials'"
        ))
        .unwrap();
    let before = bytes_of(&dir);
    let refused = refused_with_no_writer(dir.path());
    later_build_refused(&refused);
    assert_eq!(
        unchanged_of(bytes_of(&dir)),
        unchanged_of(before),
        "no byte of the state root changed"
    );
}

/// The names and bytes of `names` that a read with no write keeps: every name but a `-shm`, which a
/// reader can build, and an empty `-wal`, which a reader can make.
fn unchanged_of(names: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    names
        .into_iter()
        .filter(|(name, bytes)| {
            !(name.ends_with("-shm") || (name.ends_with("-wal") && bytes.is_empty()))
        })
        .collect()
}

/// A part past the build, beside damaged times, refuses the start before any writer opens the file:
/// no open as an administrator or of a part, no byte of the file changes, and the times are not
/// salvaged.
/// Breaks, each of which fails it: skip `later_refused`; take a part past the build as damage; open
/// the file as an administrator before `later_refused`.
#[test]
fn a_part_past_the_build_beside_damaged_times_refuses_the_start() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    crate::record_times::tests::written(dir.path());
    crate::record_times::tests::unchecked(dir.path(), "UPDATE times SET off = 2");
    by_hand(&dir)
        .execute_batch(&format!(
            "UPDATE {SCHEMA_PARTS} SET version = 99 WHERE part = 'serials'"
        ))
        .unwrap();
    let before = bytes_of(&dir);
    let refused = refused_with_no_writer(dir.path());
    later_build_refused(&refused);
    assert_eq!(
        unchanged_of(bytes_of(&dir)),
        unchanged_of(before),
        "no byte of the state root changed"
    );
}

/// Each row of each table of the state file under `root`, by the name of its table, read by a
/// connection that writes nothing: the rows that a commit left.
fn rows_of(root: &std::path::Path) -> Vec<(String, Vec<Vec<rusqlite::types::Value>>)> {
    let connection = rusqlite::Connection::open_with_flags(
        root.join(part::FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut tables = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = tables
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    drop(tables);
    names
        .into_iter()
        .map(|name| {
            let mut statement = connection
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY rowid"))
                .or_else(|_| connection.prepare(&format!("SELECT * FROM \"{name}\"")))
                .unwrap();
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get::<_, rusqlite::types::Value>(column))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}

/// The refusal of a part that a later build wrote, which names the part `serials`.
fn later_build_refused(refused: &crate::state_file::StateFileError) {
    let words = refused.to_string();
    assert!(
        words.contains("the part serials is at schema version 99")
            && words.contains("An older build must not run against a newer database"),
        "{words}"
    );
}

/// A part past the build beside damaged times, whose last commit is still in a `-wal` with frames
/// that a reader holds open, so that no close folds the log in: the start refuses, and no byte of
/// the file or of its `-wal` changes. The `-shm` can change. A crash image of the same, the file and
/// its `-wal` copied with no `-shm`, as a crash leaves them: the start refuses too, and after it
/// each row of each table reads as the file and its log held them before the start, so the rows of
/// the last commit, which only the log holds, stand, and the start wrote no row. Break: open the
/// file as a writer and fold its log in before the refusal, and the bytes of the held case change.
#[test]
fn a_part_past_the_build_in_a_held_log_or_a_crash_image_refuses_the_start() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    crate::record_times::tests::written(dir.path());
    let held = by_hand(&dir);
    held.execute_batch(&format!(
        "PRAGMA wal_autocheckpoint = 0; PRAGMA ignore_check_constraints = ON;
         PRAGMA foreign_keys = OFF; BEGIN; UPDATE times SET off = 2;
         UPDATE {SCHEMA_PARTS} SET version = 99 WHERE part = 'serials'; COMMIT;"
    ))
    .unwrap();
    let wal = dir.path().join(format!("{}-wal", part::FILE));
    assert!(
        std::fs::metadata(&wal).unwrap().len() > 0,
        "the last commit is in the log"
    );

    // The crash image, copied while the reader holds the log: the file and its log, no -shm.
    let image = tempfile::tempdir().unwrap();
    for side in ["", "-wal"] {
        let name = format!("{}{side}", part::FILE);
        std::fs::copy(dir.path().join(&name), image.path().join(&name)).unwrap();
    }
    let committed = rows_of(dir.path());

    let without_shm = |names: Vec<(String, Vec<u8>)>| -> Vec<(String, Vec<u8>)> {
        names
            .into_iter()
            .filter(|(name, _)| !name.ends_with("-shm"))
            .collect()
    };
    let before = without_shm(bytes_of(&dir));
    let refused = refused_with_no_writer(dir.path());
    later_build_refused(&refused);
    assert_eq!(
        without_shm(bytes_of(&dir)),
        before,
        "no byte of the file or of its log changed"
    );
    drop(held);

    let refused = refused_with_no_writer(image.path());
    later_build_refused(&refused);
    assert_eq!(
        rows_of(image.path()),
        committed,
        "the rows of the last commit stand, and no row of this build is written"
    );
}

/// The look with no writer: no file is `Absent`, a side file alone is `Orphans`, a state file with
/// no part is `Absent`, a part at the build reads with its rows, a part that does not read is
/// `Damaged`, and a part of an older version is `Older` and stays at its version. Breaks: open with
/// `open_part`, and the older part migrates. Open the part where the look says `Absent`, and the
/// part appears.
#[test]
fn the_look_sorts_the_part_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        SerialWitness::look(dir.path()).unwrap(),
        WitnessLook::Absent
    ));
    std::fs::write(dir.path().join(format!("{}-wal", part::FILE)), b"a log").unwrap();
    assert!(matches!(
        SerialWitness::look(dir.path()).unwrap(),
        WitnessLook::Orphans
    ));

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    match SerialWitness::look(dir.path()).unwrap() {
        WitnessLook::Store { rows, .. } => assert_eq!(rows.rows, [served("home.arpa", 40, 40)]),
        other => panic!("{other:?}"),
    }
    no_part(&dir);
    assert!(matches!(
        SerialWitness::look(dir.path()).unwrap(),
        WitnessLook::Absent
    ));
    assert_eq!(version(&dir), None, "the look made no part");

    part_at(&dir, 2);
    assert!(matches!(
        SerialWitness::look(dir.path()).unwrap(),
        WitnessLook::Older { version: 2 }
    ));
    assert_eq!(version(&dir), Some(2), "the look migrated nothing");

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir).execute_batch("DELETE FROM store").unwrap();
    assert!(matches!(
        SerialWitness::look(dir.path()).unwrap(),
        WitnessLook::Damaged { .. }
    ));
}

/// An older part with a damaged index is damage, not an older part: the look says `Damaged`, and
/// the start makes the part again with the mark. Break: skip the check of the structure below the
/// build, and the look says `Older`.
#[test]
fn an_older_part_with_a_damaged_index_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    part_at(&dir, 2);
    by_hand(&dir)
        .execute_batch(
            "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
               VALUES (randomblob(16), randomblob(16), randomblob(32), 5, 'applied', 7),
                      (randomblob(16), randomblob(16), randomblob(32), 9, 'failed', 3);
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET sql = 'CREATE INDEX applied_by_settle ON applied (at)'
               WHERE name = 'applied_by_settle';",
        )
        .unwrap();
    assert!(
        matches!(
            SerialWitness::look(dir.path()).unwrap(),
            WitnessLook::Damaged { .. }
        ),
        "{:?}",
        SerialWitness::look(dir.path())
    );
    mark(&dir);
    let found = start(&dir);
    assert!(
        matches!(found.found, WitnessFound::Damaged { .. }),
        "{:?}",
        found.found
    );
    assert!(found.store.file().unwrap().history_lost.is_some());
}

/// A part of the first step reads, and the start brings it to this build: the check of the columns
/// runs after the steps. A part of the first step with a column gone is damaged.
#[test]
fn a_part_of_the_first_step_reads_and_a_gap_in_it_is_damage() {
    for drop_column in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        part_at(&dir, 1);
        let hand = by_hand(&dir);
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
        drop(hand);
        mark(&dir);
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

/// A start beside the file of the witness of an older build reads none of it: the part of the
/// state file is the witness, and the old file stays as it was. With no state file, that file
/// shows a root that a server ran on, so the new part holds the mark of a lost history.
#[test]
fn a_start_beside_the_file_of_an_older_build_leaves_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(crate::older_build::SERIALS),
        b"the witness of an older build",
    )
    .unwrap();
    let first = start(&dir);
    assert_eq!(first.found, WitnessFound::Lost { moved: vec![] });
    assert!(first.store.file().unwrap().history_lost.is_some());
    assert_eq!(
        std::fs::read(dir.path().join(crate::older_build::SERIALS)).unwrap(),
        b"the witness of an older build"
    );
}

/// A restore whose preflight read the part of the node as kept, and that then meets no state file,
/// or a file that holds no part, makes the part with the mark of a lost history: it never
/// publishes a file with no part and no mark. Breaks: leave the part unmade for `Kept` where no
/// file stands, or leave a file with no part in place, and the case fails.
#[test]
fn a_kept_witness_that_is_gone_at_the_restore_comes_back_with_the_mark() {
    use crate::state_file::{RestoreWitness, WitnessRestored};
    for file_stands in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        match file_stands {
            true => no_part(&dir),
            false => {
                for name in [part::FILE, "state.sqlite-wal", "state.sqlite-shm"] {
                    let _ = std::fs::remove_file(dir.path().join(name));
                }
            }
        }
        let restored = crate::state_file::testing::restored_in_place(
            dir.path(),
            None,
            RestoreWitness::Kept,
            false,
        )
        .unwrap();
        assert!(
            matches!(restored.witness, WitnessRestored::Marked { .. }),
            "{file_stands}: {:?}",
            restored.witness
        );
        match SerialWitness::look(dir.path()).unwrap() {
            WitnessLook::Store { file, rows } => {
                assert!(file.history_lost.is_some(), "{file_stands}");
                assert!(rows.rows.is_empty(), "{file_stands}");
            }
            other => panic!("{file_stands}: {other:?}"),
        }
    }
}

/// The check before the mark plans what the build does for a witness that the preflight read as
/// kept and that the file holds no more: a new witness, whose part comes back with the mark, and
/// never the witness of the file. Break: map `Kept` to the witness of the file where the file holds
/// no part, and the plan is `Renewed`.
#[test]
fn the_check_of_a_kept_witness_that_the_file_holds_no_more_plans_its_salvage() {
    use crate::state_file::{RestoreWitness, StateFilePlan};
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    no_part(&dir);
    let pinned = crate::backup::PinnedRoot::open(dir.path()).unwrap();
    let planned =
        crate::state_file::testing::restore_plan(&pinned, false, RestoreWitness::Kept).unwrap();
    assert_eq!(planned.finishing, None);
    match planned.plan {
        StateFilePlan::Salvage {
            file,
            problem,
            of_witness: true,
        } => {
            assert_eq!(file, dir.path().join(part::FILE));
            assert!(problem.contains("holds it no more"), "{problem}");
        }
        other => panic!("{other:?}"),
    }
}
